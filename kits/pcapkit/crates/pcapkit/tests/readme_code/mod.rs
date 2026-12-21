use pcapkit::flow::{self, PortFilter};

pub fn dhcp_packets(file: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = PortFilter::default();
    ports.udp.insert(67);
    for packet in flow::packets(file)? {
        let packet = packet?;
        if ports.matches(&packet) {
            println!("{:?} {:?}", packet.time, packet.payload);
        }
    }
    Ok(())
}
