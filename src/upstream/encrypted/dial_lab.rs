//! Exercise the real Channel and JoinSet. Loopback peers accept a TLS ClientHello
//! and hold its handshake until the common deadline.
use super::*;

use std::future::poll_fn;
use tokio::net::TcpListener;

fn cpu() -> Duration {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_PROCESS_CPUTIME_ID)
        .unwrap()
        .into()
}
async fn one_run(n: usize, budget_ms: u64) -> (usize, usize, u128, u128) {
    let mut listeners = Vec::new();
    let mut addresses = vec![];
    for _ in 0..n {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addresses.push(l.local_addr().unwrap());
        listeners.push(l);
    }
    let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut peers = tokio::task::JoinSet::new();
    for listener in listeners {
        let count = opened.clone();
        peers.spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::Relaxed);
            let mut client_hello = [0; 1];
            assert!(socket.peek(&mut client_hello).await.unwrap() > 0);
            std::future::pending::<()>().await;
        });
    }
    let up = Upstream {
        name: "dial experiment".into(),
        proto: Proto::Dot,
        host: "resolver.test".into(),
        port: 853,
        path: String::new(),
        bootstrap_ip: None,
        timeout_ms: budget_ms,
        ip_stack: IpStack::V4,
    };
    let ch = Channel::new(
        up,
        Arc::new(base_tls_config()),
        Arc::new(Bootstrap::new()),
        Arc::new(vec![]),
        tokio::sync::watch::channel(0).1,
    );
    let before = cpu();
    let start = Instant::now();
    let mut error = String::new();
    let mut polls = 0;
    let deadline = start + Duration::from_millis(budget_ms);
    let mut f = Box::pin(ch.dial_happy_eyeballs(&addresses, Some(deadline), &mut error));
    // Observe a fixed prefix. The eighth slot fills at 7/8 of the budget at the
    // latest, and the deadline frees slots. Stay 1/16 away from both.
    let result = tokio::time::timeout(
        Duration::from_millis(budget_ms * 15 / 16),
        poll_fn(|cx| {
            polls += 1;
            f.as_mut().poll(cx)
        }),
    )
    .await;
    let elapsed = start.elapsed().as_micros();
    let used = (cpu() - before).as_micros();
    drop(f);
    assert!(result.is_err());
    peers.shutdown().await;
    (polls, opened.load(Ordering::Relaxed), elapsed, used)
}

#[tokio::test]
async fn saturated_pool_does_not_repoll_expired_stagger() {
    for candidates in [8, 16] {
        let (polls, started, elapsed_us, cpu_us) = one_run(candidates, 1600).await;
        eprintln!(
            "DIAL candidates={candidates} polls={polls} sockets={started} elapsed_us={elapsed_us} cpu_us={cpu_us}"
        );
        assert_eq!(started, 8, "candidate count {candidates}");
        assert!(
            polls <= 32,
            "candidate count {candidates}: polled the dialer {polls} times while the pool was full"
        );
    }
}

#[tokio::test]
async fn expired_stagger_launches_next_candidate_when_a_slot_opens() {
    let up = Upstream {
        name: "dial scheduler slot release".into(),
        proto: Proto::Dot,
        host: "resolver.test".into(),
        port: 853,
        path: String::new(),
        bootstrap_ip: None,
        timeout_ms: 3000,
        ip_stack: IpStack::V4,
    };
    let channel = Channel::new(
        up,
        Arc::new(base_tls_config()),
        Arc::new(Bootstrap::new()),
        Arc::new(vec![]),
        tokio::sync::watch::channel(0).1,
    );
    let mut addresses = Vec::new();
    let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut releases = Vec::new();
    let mut peers = tokio::task::JoinSet::new();
    for index in 0..9 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addresses.push(listener.local_addr().unwrap());
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        releases.push(release_tx);
        let accepted_tx = accepted_tx.clone();
        peers.spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            accepted_tx.send(index).unwrap();
            let mut hello = [0; 1];
            assert!(socket.peek(&mut hello).await.unwrap() > 0);
            let _ = release_rx.await;
        });
    }
    drop(accepted_tx);

    let dial = tokio::spawn(async move {
        let mut error = String::new();
        channel
            .dial_happy_eyeballs(
                &addresses,
                Some(Instant::now() + Duration::from_secs(3)),
                &mut error,
            )
            .await
    });

    let mut started = Vec::new();
    for _ in 0..8 {
        started.push(
            tokio::time::timeout(Duration::from_secs(1), accepted_rx.recv())
                .await
                .expect("each available dial slot should connect")
                .expect("the accept observer should stay open"),
        );
    }
    assert_eq!(started, (0..8).collect::<Vec<_>>());

    tokio::time::sleep(HAPPY_EYEBALLS_DELAY + Duration::from_millis(50)).await;
    let released_at = Instant::now();
    releases.remove(0).send(()).unwrap();
    let ninth = tokio::time::timeout(Duration::from_secs(1), accepted_rx.recv())
        .await
        .expect("an expired stagger should use the newly free slot immediately")
        .expect("the accept observer should stay open");
    assert_eq!(ninth, 8);
    assert!(
        released_at.elapsed() < Duration::from_millis(100),
        "the next address should start immediately after an overdue stagger frees a slot"
    );

    dial.abort();
    let _ = dial.await;
    peers.shutdown().await;
}
