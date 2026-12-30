#!/usr/bin/env python3
"""Run the public contract against a foreground executable, without Cargo."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import errno
import json
import os
from pathlib import Path
import random
from select import select
import socket
import stat
from struct import pack, unpack
import subprocess
import tempfile
import time
import tomllib


IP = '127.0.0.1'
TIMEOUT = 10
CAPACITY = 4
# All queries have explicit routes, including the ones whose replies we withhold.
ROUTES = {b'test': 0, b'corp.test': 1, b'direct.corp.test': 2,
          **{f'zone{i}.test'.encode(): i % 2 for i in range(7)}}


def config_contract(binary, root):
    def config(*args):
        return subprocess.run([binary, 'config', *args], cwd=root, capture_output=True,
                              timeout=TIMEOUT, text=True)

    path = root / 'raced.toml'
    candidates = [f'HTTPS://resolver.test?profile=private-{n}' for n in range(8)]

    def create(endpoint):
        return config('init', '--output', path, '--upstream', endpoint, '--timeout', '0',
                      '--split-dns', 'corp.test=upstream.0')

    with ThreadPoolExecutor(max_workers=len(candidates)) as workers:
        results = list(workers.map(create, candidates))
    winners = [url for url, result in zip(candidates, results) if not result.returncode]
    assert len(winners) == 1, results
    assert all(result.returncode >= 0 and 'private-' not in result.stderr for result in results)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    original = path.read_bytes()
    parsed = tomllib.loads(original.decode())
    upstream = parsed['upstream']['0']
    assert upstream['endpoint'] == winners[0] and upstream['timeout'] == 0
    assert parsed['split_dns'] == {'corp.test': 'upstream.0'}
    for args in [('check',), ('explain', 'x.CORP.test.')]:
        result = config(*args, '-c', path)
        assert result.returncode == 0, result
        assert 'private-' not in result.stdout + result.stderr
    assert 'upstream.0' in result.stdout and 'corp.test' in result.stdout.lower()
    for extra in [('--cache-size', '16385'), ('--listen', '127.0.0.1:0'),
                  ('--no-cache', '--cache-size', '1'), ('--split-dns', 'corp.test=absent')]:
        result = config('init', '-o', path, '--force', '--upstream', winners[0], *extra)
        assert result.returncode > 0 and 'private-' not in result.stderr, result
        assert path.read_bytes() == original, extra


def pair(stack):
    """Reserve the same ephemeral port on UDP and TCP."""
    for _ in range(16):
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        tcp = stack.enter_context(socket.socket())
        udp.bind((IP, 0))
        try:
            tcp.bind(udp.getsockname())
        except OSError as err:
            if err.errno != errno.EADDRINUSE:
                raise
            udp.close()
            tcp.close()
            continue
        tcp.listen()
        udp.settimeout(TIMEOUT)
        tcp.settimeout(TIMEOUT)
        return udp, tcp
    raise RuntimeError('could not reserve a loopback UDP/TCP pair')


def configuration(port, upstreams):
    text = f'''[service]
cache_size = {CAPACITY}
split_negative_ttl = 60
log_level = "warn"
[listener.0]
ip = "{IP}"
port = {port}
'''
    targets = ['upstream.0', 'upstream.1', f'{IP}:{upstreams[2]}']
    for i, addr in enumerate(upstreams[:2]):
        text += f'[upstream.{i}]\nendpoint = "{IP}:{addr}"\ntimeout = 5000\n'
    text += '[split_dns]\n'
    for suffix, server in ROUTES.items():
        text += f'"{suffix.decode()}" = "{targets[server]}"\n'
    return text


@contextmanager
def daemon(binary, root, upstreams):
    control = root / 'ctl'
    config = root / 'dnsrivet.toml'
    with ExitStack() as reservation:
        port = pair(reservation)[0].getsockname()[1]
        config.write_text(configuration(port, upstreams))
    env = os.environ.copy()
    env.pop('DNSRIVET_SERVICE', None)
    args = [binary, 'run', '--config', config, '--control-socket', control]
    with (root / 'log').open('w+') as log:
        child = subprocess.Popen(args, env=env, cwd=root, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + TIMEOUT
            while child.poll() is None and time.monotonic() < deadline:
                if control.exists():
                    try:
                        stats(control)
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        pass
                time.sleep(0.01)
            else:
                log.seek(0)
                raise RuntimeError(f'foreground daemon unavailable: {log.read()}')
            assert stat.S_IMODE(control.stat().st_mode) == 0o600
            yield (IP, port), control
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
        assert child.returncode == 0 and not control.exists(), 'unclean shutdown'


def command(path, request):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(TIMEOUT)
        stream.connect(str(path))
        stream.sendall(request + b'\n')
        with stream.makefile('rb') as reader:
            return reader.read()


def stats(path):
    status, body = command(path, b'STATS JSON').split(b'\n', 1)
    assert status == b'OK', status
    return json.loads(body)


def flush(path, expected):
    result = command(path, b'FLUSH')
    assert result.split()[:3] == [b'OK', b'flushed', str(expected).encode()], result
    assert stats(path)['cache']['entries'] == 0


def expect_ready(sockets, expected):
    ready, _, _ = select(sockets, [], [], TIMEOUT)
    if not ready:
        raise TimeoutError('no reply or upstream request')
    assert ready == [expected], (sockets.index(expected), [sockets.index(s) for s in ready])


def expect_packet(actual, expected, ttls=(), age=0):
    # A hit can cross a whole second between the send and the receive. All
    # ordinary records must age together. Compare every other byte exactly.
    adjusted = bytearray(expected)
    removed = None
    for offset in ttls:
        field = slice(offset, offset + 4)
        original = int.from_bytes(expected[field], 'big')
        remaining = int.from_bytes(actual[field], 'big')
        assert 0 < remaining <= original and original - remaining <= age
        if removed is None:
            removed = original - remaining
        assert removed == original - remaining
        adjusted[field] = actual[field]
    assert actual == adjusted, f'expected {adjusted.hex()}, received {actual.hex()}'


def exchange(client, servers, query, reply, *, route, expected, ttls=(), since=None):
    """A hit must arrive on the client before any upstream sees a packet."""
    sockets = [client, *servers]
    client.send(query)
    if route is not None:
        server = servers[route]
        expect_ready(sockets, server)
        forwarded, peer = server.recvfrom(65535)
        assert forwarded[2:] == query[2:], forwarded.hex()
        server.sendto(forwarded[:2] + reply[2:], peer)
    expect_ready(sockets, client)
    actual = client.recv(65535)
    age = int(time.monotonic() - since) if since is not None else 0
    expect_packet(actual, query[:2] + expected[2:], ttls, age)


def read_corpus(path):
    cases = {}
    for line in path.read_text().splitlines():
        row = json.loads(line)
        case = row['id']
        if not case or case in cases or not isinstance(row['hit'], bool):
            raise ValueError(f'invalid or duplicate case {case!r}')
        query = bytes.fromhex(row['query'])
        reply = bytes.fromhex(row['reply'])
        if (not query[12:].startswith(b'\x01a\x04test\0') or reply[:2] != query[:2]
                or query[4:6] != b'\0\1' or reply[4:6] != b'\0\1'
                or query[12:24] != reply[12:24] or not reply[2] & 128):
            raise ValueError(f'case {case} must use the reserved a.test fixture and matching IDs')
        if row.keys() - {'id', 'query', 'reply', 'hit', 'ttl', 'first'}:
            raise ValueError(f'unknown field in {case}')
        for offset in row.get('ttl', []):
            if not row['hit'] or not 24 <= offset <= len(reply) - 4:
                raise ValueError(f'invalid TTL position in {case}')
        cases[case] = row
    if not cases:
        raise ValueError('empty DNS corpus')
    return cases


def replay(client, servers, control, cases):
    for case, row in cases.items():
        query = bytes.fromhex(row['query'])
        reply = bytes.fromhex(row['reply'])
        expected = bytes.fromhex(row.get('first', row['reply']))
        then = time.monotonic()
        try:
            exchange(client, servers, query, reply, route=0, expected=expected)
            again = b'\x56\x78' + query[2:]
            exchange(client, servers, again, reply, route=None if row['hit'] else 0,
                     expected=expected, ttls=row.get('ttl', []), since=then)
            flush(control, int(row['hit']))
        except Exception as error:
            error.add_note(f'corpus case {case}')
            raise


def question(ident, labels, flags=0x0100, opt=b'', kind=1):
    name = b''.join(bytes([len(label)]) + label for label in labels) + b'\0'
    return (pack('!6H', ident, flags, 1, 0, 0, int(bool(opt))) + name
            + pack('!HH', kind, 1) + opt)


def answer(query, data, kind=1):
    # The responder emits one RR and no OPT. The template ends at QCLASS.
    return (pack('!6H', int.from_bytes(query[:2], 'big'), 0x8180, 1, 1, 0, 0)
            + query[12:] + pack('!HHHIH', 0xc00c, kind, 1, 3600, len(data)) + data)


def destination(labels):
    # Match whole labels, independent of the order/index in the config.
    matches = []
    for suffix, route in ROUTES.items():
        parts = tuple(suffix.split(b'.'))
        if labels[-len(parts):] == parts:
            matches.append((len(parts), route))
    return max(matches)[1]


def exercise_model(client, servers, control, seed, steps):
    rng = random.Random(seed)
    cache = {}  # Insertion order, least recently used first.
    before = stats(control)
    hits = misses = 0
    for step in range(steps):
        if rng.randrange(17) == 0:
            flush(control, len(cache))
            cache.clear()
        if cache and rng.randrange(3) == 0:
            labels, flags, edns = rng.choice(list(cache))
            labels = tuple(label.swapcase() for label in labels)
        else:
            prefix = rng.choice([b'a', b'A', b'direct.corp', b'X.Y', b'\xff',
                                 rng.randbytes(rng.randint(1, 63))])
            suffix = rng.choice(list(ROUTES))
            labels = (prefix, *suffix.split(b'.'))
            flags = rng.choice([0x100, 0x100, 0x110, 0x120, 0x140, 0])
            edns = rng.choice(['none', 'empty', 'do', 'padded'])
        if step == 0:  # Largest legal expanded name including the root.
            labels = (b'a' * 63, b'b' * 63, b'c' * 63, b'd' * 56, b'test')
        canonical = tuple(label.lower() for label in labels)
        route = destination(canonical)
        key = canonical, flags, edns
        reusable = route != 2 and flags in (0x100, 0x110, 0x120) and edns != 'padded'
        padding = pack('!HH', 12, 0) if edns == 'padded' else b''
        size = rng.choice([512, 1232, 4096, 65535])
        opt = b''
        if edns != 'none':
            opt = pack('!BHHIH', 0, 41, size, 0x8000 if edns == 'do' else 0, len(padding)) + padding
        query = question(step % 65536, labels, flags, opt)
        hit = key in cache
        if hit:
            hits += 1
            data, since = cache.pop(key)
        else:
            misses += int(reusable)
            data = pack('!BBH', 192, route, step % 65536)
            since = time.monotonic()
        if reusable:
            cache[key] = data, since
            if len(cache) > CAPACITY:
                del cache[next(iter(cache))]
        expected = answer(question(step % 65536, labels, flags), data)
        try:
            exchange(client, servers, query, expected, route=None if hit else route,
                     expected=expected, ttls=[len(expected) - 10] if hit else [], since=since)
        except Exception as error:
            error.add_note(f'seed={seed} step={step} query={query.hex()} hit={hit} route={route}')
            raise
    after = stats(control)
    for group, metric, count in [('queries', 'udp', steps), ('routing', 'split_manual', steps),
                                 ('cache', 'hits', hits), ('cache', 'misses', misses)]:
        actual = after[group][metric] - before[group][metric]
        assert actual == count, (group, metric, actual, count, seed)
    assert after['cache']['entries'] == len(cache)
    flush(control, len(cache))


def fuzz_replies(client, servers, control, seed, steps, cases):
    """Mutate valid replies while retaining the transport's matching question."""
    rng = random.Random(seed)
    seeds = [row for row in cases.values() if row['hit']]
    for step in range(steps):
        row = rng.choice(seeds)
        query = bytes.fromhex(row['query'])
        reply = bytearray.fromhex(row['reply'])
        # Each mutation invalidates the RR envelope, independent of record type.
        # Split SOA rewriting and admission both require a complete envelope.
        operation = rng.randrange(4)
        if operation == 0:
            del reply[rng.randrange(24, len(reply)):]
        elif operation == 1:
            reply.extend(rng.randbytes(rng.randint(1, 64)))
        elif operation == 2:
            i = rng.choice((6, 8, 10))
            reply[i:i + 2] = pack('!H', rng.randint(256, 65535))
        else:
            i = rng.choice(row['ttl']) + 4  # RDLENGTH after the TTL
            reply[i:i + 2] = pack('!H', rng.randint(len(reply), 65535))
        try:
            for ident in (0, 65535):
                exchange(client, servers, pack('!H', ident) + query[2:], reply,
                         route=0, expected=reply)
        except Exception as error:
            error.add_note(f'seed={seed} step={step} original={row["id"]} reply={reply.hex()}')
            raise
    flush(control, 0)


def local_errors(client, servers, control):
    before = stats(control)['queries']
    query = question(1, (b'a', b'test'))
    for count in (2, 3, 17):
        packet = pack('!6H', count, 0x0100, count, 0, 0, 0) + query[12:] * count
        expected = pack('!6H', count, 0x8181, 0, 0, 0, 0)
        exchange(client, servers, packet, b'', route=None, expected=expected)
    after = stats(control)['queries']
    assert after['local_errors'] - before['local_errors'] == 3
    assert after['servfail_sent'] == before['servfail_sent']


def frame(packet):
    return pack('!H', len(packet)) + packet


def read_frame(reader):
    length, = unpack('!H', reader.read(2))
    packet = reader.read(length)
    assert len(packet) == length
    return packet


def pipeline(address, server, control):
    # Hold every reply until all of the requests are observable upstream.
    # A flush in between fences publication, but must allow delivery (#70).
    before = stats(control)['queries']['tcp']
    requests = [question(i, (str(i).encode(), b'test')) for i in range(20)]
    expected = {q[12:]: answer(q, b'\xc0\x00\x02\x01') for q in requests}
    with socket.create_connection(address, TIMEOUT) as client, client.makefile('rb') as reader:
        frames = b''.join(map(frame, requests))
        client.sendall(frames[:1])
        client.sendall(frames[1:])
        waiting = [server.recvfrom(65535) for _ in requests]
        assert {q[12:] for q, _ in waiting} == expected.keys()
        flush(control, 0)
        for q, peer in reversed(waiting):
            server.sendto(q[:2] + expected[q[12:]][2:], peer)
        assert sorted(read_frame(reader) for _ in requests) == sorted(expected.values())
    after = stats(control)
    assert after['queries']['tcp'] - before == len(requests)
    assert after['cache']['entries'] == 0


def retry_tcp(address, udp, tcp, control):
    # Wrong ID and wrong question precede the real TC answer. A TCP client
    # must get the complete 65535-byte answer through a new upstream TCP stream.
    q = question(42, (b'big', b'test'), kind=65280)
    data = bytes(65535 - len(q) - 12)
    with socket.create_connection(address, TIMEOUT) as client, client.makefile('rb') as reader:
        client.sendall(frame(q))
        sent, peer = udp.recvfrom(65535)
        assert sent[2:] == q[2:]
        wrong = answer(sent, b'wrong', 65280)
        udp.sendto(bytes([wrong[0] ^ 1]) + wrong[1:], peer)
        udp.sendto(wrong[:13] + b'bad' + wrong[16:], peer)
        udp.sendto(sent[:2] + b'\x83\x80' + sent[4:], peer)
        expect_ready([client, tcp], tcp)
        stream, _ = tcp.accept()
        stream.settimeout(TIMEOUT)
        with stream, stream.makefile('rb') as upstream:
            retried = read_frame(upstream)
            assert retried[2:] == q[2:]
            stream.sendall(frame(answer(retried, data, 65280)))
        assert read_frame(reader) == answer(q, data, 65280)
        # Lost TCP reply after one byte of the frame length. The split rule
        # must fail locally without reaching a different route or caching it.
        before = stats(control)['queries']['servfail_sent']
        client.sendall(frame(q))
        sent, peer = udp.recvfrom(65535)
        assert sent[2:] == q[2:]
        udp.sendto(sent[:2] + b'\x83\x80' + sent[4:], peer)
        stream, _ = tcp.accept()
        stream.settimeout(TIMEOUT)
        with stream, stream.makefile('rb') as upstream:
            assert read_frame(upstream)[2:] == q[2:]
            stream.sendall(b'\x01')
        assert read_frame(reader) == q[:2] + b'\x81\x82' + q[4:]
        assert stats(control)['queries']['servfail_sent'] == before + 1


def run(binary, seed, steps):
    cases = read_corpus(Path(__file__).with_name('corpus.jsonl'))
    with tempfile.TemporaryDirectory(prefix='dr-', dir='/tmp') as tmp, ExitStack() as stack:
        config_contract(binary, Path(tmp))
        pairs = [pair(stack) for _ in range(3)]
        servers = [udp for udp, _ in pairs]
        ports = [server.getsockname()[1] for server in servers]
        address, control = stack.enter_context(daemon(binary, Path(tmp), ports))
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(TIMEOUT)
        client.connect(address)
        assert command(control, b'UNKNOWN') == b'ERR unknown command\n'
        local_errors(client, servers, control)
        replay(client, servers, control, cases)
        exercise_model(client, servers, control, seed, steps)
        fuzz_replies(client, servers, control, seed, steps, cases)
        pipeline(address, servers[0], control)
        retry_tcp(address, *pairs[0], control)
        summary = stats(control)
        assert summary['routing']['system_fallback'] == 0
        assert summary['cache']['entries'] == 0
        assert not select([s for pair in pairs for s in pair], [], [], 0)[0], 'extra upstream traffic'
        cli = subprocess.run([binary, 'stats', '--json', '--socket', control],
                             capture_output=True, check=True, timeout=TIMEOUT)
        assert json.loads(cli.stdout)['queries'] == summary['queries']
    print(f'PASS foreground: {len(cases)} cases, seed={seed} steps={steps}, '
          'routing, LRU, reply fuzzing, flush race, TCP retry')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('contract assertions require Python without -O')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--seed', type=int, default=20261230)
    parser.add_argument('--steps', type=int, default=256)
    args = parser.parse_args()
    if args.steps < 1:
        parser.error('--steps must be positive')
    run(args.binary.resolve(strict=True), args.seed, args.steps)
