# pcapkit-cli

The `pcapkit` command: inspect, list and convert pcap and pcapng capture files. It reads files only; it does not capture.

```sh
cargo install pcapkit-cli
```

```sh
pcapkit info capture.pcapng
pcapkit list capture.pcapng --udp-port 67 --udp-port 68
pcapkit convert capture.pcapng capture.pcap
```

`convert` refuses to replace an existing file unless given `--force`, and warns about what the output format cannot
hold. `pcapkit --help` lists every option. The parsers are in the [`pcapkit`](https://crates.io/crates/pcapkit) library.

Licensed under Apache-2.0.
