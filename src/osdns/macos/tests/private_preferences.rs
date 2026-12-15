//! Real SCPreferences and scutil sessions on a private plist. Only networksetup
//! is simulated because it always addresses the live system by service name.

use super::*;

const RENAMED: &[(&str, &str)] = &[
    ("wifi-id", "Renamed"),
    ("new-id", "Wi-Fi"),
    ("lan-id", "USB LAN"),
];

fn write_set(path: &Path, location: &str, names: &[(&str, &str)]) {
    let mut links = String::new();
    let mut services = String::new();
    for (i, (id, name)) in names.iter().enumerate() {
        links.push_str(&format!(
            "<key>{id}</key><dict><key>__LINK__</key><string>/NetworkServices/{id}</string></dict>"
        ));
        services.push_str(&format!(
            "<key>{id}</key><dict><key>UserDefinedName</key><string>{name}</string>
                 <key>Interface</key><dict><key>DeviceName</key><string>en9{i}</string>
                 <key>Hardware</key><string>Ethernet</string>
                 <key>Type</key><string>Ethernet</string></dict></dict>"
        ));
    }
    std::fs::write(
        path,
        format!(
            r#"<plist version="1.0"><dict>
            <key>CurrentSet</key><string>/Sets/{location}</string>
            <key>Sets</key><dict><key>{location}</key><dict>
            <key>UserDefinedName</key><string>Home</string>
            <key>Network</key><dict><key>Service</key><dict>{links}</dict></dict>
            </dict></dict><key>NetworkServices</key><dict>{services}</dict>
            </dict></plist>"#
        ),
    )
    .unwrap();
}

#[test]
fn stale_name_is_rejected_before_writing() {
    let backup = identified_backup();
    let fixture = RestoreFixture::new(&backup, &[]);
    let path = fixture.root.join("private network.plist");
    let file = Some(path.to_str().unwrap());
    let old = &backup.services[0].service;
    write_set(
        &path,
        "home-id",
        &[("wifi-id", "Wi-Fi"), ("lan-id", "USB LAN")],
    );
    backup
        .write_checked(file, old, |name| {
            assert_eq!(name, "Wi-Fi");
            Ok(())
        })
        .unwrap();
    write_set(&path, "home-id", RENAMED);
    let err = backup
        .write_checked(file, old, |_| panic!("wrote to a reused service name"))
        .unwrap_err();
    assert!(err.contains("changed during DNS update"));
}

#[test]
fn restore_retains_an_unlisted_service_until_it_is_visible_or_deleted() {
    for deleted in [false, true] {
        let fixture = RestoreFixture::new(
            &identified_backup(),
            &[("Renamed", &["127.0.0.1"]), ("USB LAN", &["127.0.0.1"])],
        );
        let persisted = std::fs::read(&fixture.path).unwrap();
        let path = fixture.root.join("private network.plist");
        let file = Some(path.to_str().unwrap());
        let members = [
            ("wifi-id", "Renamed"),
            ("lan-id", "USB LAN"),
            ("other-id", "Internal"),
        ];
        write_set(&path, "home-id", &members);
        let restore = |listed: &str, rollback| {
            restore_at(
                &fixture.path,
                rollback,
                |b| {
                    let network = identity::current_from(file, || Ok(listed.into()))?;
                    verify_location(b, &network.location)?;
                    restore_services(b, network)
                },
                |name| Ok(fixture.dns.borrow()[name].clone()),
                |b, target, servers| {
                    b.write_checked(file, target, |name| {
                        fixture
                            .dns
                            .borrow_mut()
                            .insert(name.into(), servers.to_vec());
                        Ok(())
                    })
                },
                |b| verify_location(b, "home-id"),
            )
        };

        let partial = "header\nUSB LAN\n";
        for rollback in [None, Some(2)] {
            let err = restore(partial, rollback).unwrap_err();
            assert!(err.contains("still exists in SystemConfiguration"), "{err}");
            assert_eq!(std::fs::read(&fixture.path).unwrap(), persisted);
            assert_eq!(fixture.dns.borrow()["Renamed"], ["127.0.0.1"]);
            assert_eq!(fixture.dns.borrow()["USB LAN"], ["127.0.0.1"]);
        }

        // The unrelated internal service stays unlisted in both cases.
        if deleted {
            write_set(&path, "home-id", &members[1..]);
            fixture.dns.borrow_mut().remove("Renamed");
            restore(partial, None).unwrap();
        } else {
            restore("header\nUSB LAN\nRenamed\n", None).unwrap();
            assert_eq!(fixture.dns.borrow()["Renamed"], ["192.0.2.53"]);
        }
        assert!(fixture.dns.borrow()["USB LAN"].is_empty());
        assert!(!fixture.path.exists());
    }
}

#[test]
fn watchdog_and_interrupted_restore_follow_both_service_ids() {
    let mut backup = identified_backup();
    backup.services[0].servers.push("192.0.2.54".into());
    let fixture = RestoreFixture::new(
        &backup,
        &[
            ("Renamed", &["127.0.0.1"]),
            ("Wi-Fi", &["198.51.100.53"]),
            ("USB LAN", &["127.0.0.1"]),
        ],
    );
    let path = fixture.root.join("private network.plist");
    let file = Some(path.to_str().unwrap());
    write_set(&path, "home-id", RENAMED);
    let replacement = identified("Wi-Fi", "new-id");
    let renamed = identified("Renamed", "wifi-id");
    let read = || identity::current_from(file, || Ok("header\nWi-Fi\nUSB LAN\nRenamed\n".into()));
    let network = read().unwrap();
    assert_eq!(network.services[0], replacement);
    assert_eq!(network.services[2], renamed);
    let snapshots: Vec<_> = network
        .services
        .iter()
        .map(|s| (s.clone(), fixture.dns.borrow()[&s.name].clone()))
        .collect();
    let server = "127.0.0.1".parse().unwrap();
    prepare_watchdog_backup(&mut backup, &snapshots, server, |updated| {
        write_backup_at(&fixture.path, updated)
    })
    .unwrap();
    let mut saved = read_backup_at(&fixture.path).unwrap();
    assert_eq!(saved.services.len(), 3);
    assert_eq!(
        saved.original(&renamed).unwrap().servers,
        ["192.0.2.53", "192.0.2.54"]
    );
    assert_eq!(
        saved.original(&replacement).unwrap().servers,
        ["198.51.100.53"]
    );
    prepare_watchdog_backup(&mut saved, &snapshots, server, |_| {
        panic!("snapshot already exists")
    })
    .unwrap();
    let watched = watched_services(&saved, snapshots, "127.0.0.1");
    let drifted = services_needing_reassert(&watched, "127.0.0.1");
    assert_eq!(drifted, [&replacement]);
    saved
        .write_checked(file, drifted[0], |name| {
            fixture
                .dns
                .borrow_mut()
                .insert(name.into(), vec![server.to_string()]);
            Ok(())
        })
        .unwrap();

    let persisted = std::fs::read(&fixture.path).unwrap();
    let restore = |interrupt: bool| {
        restore_at(
            &fixture.path,
            None,
            |b| {
                let network = read()?;
                verify_location(b, &network.location)?;
                restore_services(b, network)
            },
            |name| Ok(fixture.dns.borrow()[name].clone()),
            |b, target, servers| {
                let result = b.write_checked(file, target, |name| {
                    fixture
                        .dns
                        .borrow_mut()
                        .insert(name.into(), servers.to_vec());
                    if interrupt {
                        assert_eq!(name, "Renamed", "write after the location changed");
                        write_set(&path, "work-id", RENAMED);
                    }
                    Ok(())
                });
                // The later inventory check would also catch the location change.
                if interrupt && *target == renamed {
                    assert!(result.is_err(), "first write missed the location change");
                }
                result
            },
            |b| verify_location(b, &read()?.location),
        )
    };
    assert!(restore(true).unwrap_err().contains("location changed"));
    assert_eq!(std::fs::read(&fixture.path).unwrap(), persisted);
    assert_eq!(
        fixture.dns.borrow()["Renamed"],
        ["192.0.2.53", "192.0.2.54"]
    );
    assert_eq!(fixture.dns.borrow()["USB LAN"], ["127.0.0.1"]);
    assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["127.0.0.1"]);
    write_set(&path, "home-id", RENAMED);
    restore(false).unwrap();
    assert_eq!(
        fixture.dns.borrow()["Renamed"],
        ["192.0.2.53", "192.0.2.54"]
    );
    assert!(fixture.dns.borrow()["USB LAN"].is_empty());
    assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["198.51.100.53"]);
    assert!(!fixture.path.exists());
}
