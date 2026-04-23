from pox.core import core
import pox.openflow.libopenflow_01 as of

log = core.getLogger()

def _handle_PacketIn(event):
    packet = event.parsed
    if not packet:
        return

    ip_packet = packet.find('ipv4')

    if ip_packet:
        src_ip = str(ip_packet.srcip)
        dst_ip = str(ip_packet.dstip)

        log.info("IP Packet: %s -> %s", src_ip, dst_ip)

        # BLOCK h1 (10.0.0.1) ↔ h3 (10.0.0.3)
        if (src_ip == "10.0.0.1" and dst_ip == "10.0.0.3") or \
           (src_ip == "10.0.0.3" and dst_ip == "10.0.0.1"):

            log.info("BLOCKED: h1 <-> h3")
            return  # DROP

    # ALLOW others
    msg = of.ofp_packet_out()
    msg.data = event.ofp
    msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
    event.connection.send(msg)

def launch():
    core.openflow.addListenerByName("PacketIn", _handle_PacketIn)

