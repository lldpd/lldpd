import socket
import struct
import time

import pytest
import pyroute2
import scapy.all
import scapy.contrib.lldp


@pytest.mark.skipif("'CDP' not in config.lldpd.protocols", reason="CDP not supported")
@pytest.mark.parametrize("argument, expected", [("-cc", "CDPv1"), ("-ccc", "CDPv2")])
def test_cdp(lldpd, lldpcli, links, namespaces, argument, expected):
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-c", "-ll", "-r")
    with namespaces(2):
        lldpd(argument, "-ll")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.via"] == expected
        assert out["lldp.eth0.chassis.local"] == "ns-2.example.com"
        assert out["lldp.eth0.chassis.name"] == "ns-2.example.com"
        assert out["lldp.eth0.chassis.descr"].startswith(
            "Linux running on Spectacular GNU/Linux 2016"
        )
        assert out["lldp.eth0.port.ifname"] == "eth1"
        assert out["lldp.eth0.port.descr"] == "eth1"


@pytest.mark.skipif("'CDP' not in config.lldpd.protocols", reason="CDP not supported")
def test_smart_filter_cdp_versions(lldpd, lldpcli, links, namespaces):
    """CDPv1 and CDPv2 should be counted as a single protocol.

    With two LLDP, one CDPv1 and one CDPv2 neighbors on the same port,
    the smart filter has a tie between LLDP and CDP and selects LLDP.
    Counting CDP versions separately would select CDPv1 instead and
    incorrectly hide the LLDP neighbors.
    """
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-c", "-r")

    def lldp_frame(src, chassis, port, name):
        return (
            scapy.all.Ether(src=src, dst=scapy.contrib.lldp.LLDP_NEAREST_BRIDGE_MAC)
            / scapy.contrib.lldp.LLDPDUChassisID(
                subtype=scapy.contrib.lldp.LLDPDUChassisID.SUBTYPE_MAC_ADDRESS,
                id=chassis,
            )
            / scapy.contrib.lldp.LLDPDUPortID(
                subtype=scapy.contrib.lldp.LLDPDUPortID.SUBTYPE_INTERFACE_NAME,
                id=port,
            )
            / scapy.contrib.lldp.LLDPDUTimeToLive(ttl=120)
            / scapy.contrib.lldp.LLDPDUSystemName(system_name=name)
            / scapy.contrib.lldp.LLDPDUEndOfLLDPDU()
        )

    def cdp_frame(src, version, device, port, software):
        payload = struct.pack("!BBH", version, 180, 0)
        for tlv_type, value in (
            (0x0001, device),  # Device ID
            (0x0003, port),  # Port ID
            (0x0004, struct.pack("!I", 0x09)),  # Capabilities
            (0x0005, software),  # Software
        ):
            payload += struct.pack("!HH", tlv_type, len(value) + 4) + value
        llc = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"
        return scapy.all.Ether(
            src=src, dst="01:00:0c:cc:cc:cc", type=len(llc) + len(payload)
        ) / scapy.all.Raw(llc + payload)

    with namespaces(2):
        for frame in (
            lldp_frame(
                "04:fe:7f:00:00:01",
                b"\x04\xfe\x7f\x00\x00\x01",
                "Gi0/1",
                "dlink-switch",
            ),
            lldp_frame(
                "04:fe:7f:00:00:02",
                b"\x04\xfe\x7f\x00\x00\x02",
                "eth0",
                "windows-endpoint",
            ),
            cdp_frame("04:fe:7f:00:00:03", 1, b"mikrotik", b"ether1", b"RouterOS"),
            cdp_frame("04:fe:7f:00:00:04", 2, b"fanvil-phone", b"WAN", b"Fanvil"),
        ):
            scapy.all.sendp(frame, iface="eth1", verbose=False)
        time.sleep(2)
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors")
        assert out["lldp.eth0.via"] == ["LLDP", "LLDP"]
        assert out["lldp.eth0.chassis.name"] == [
            "dlink-switch",
            "windows-endpoint",
        ]


@pytest.mark.skipif("'FDP' not in config.lldpd.protocols", reason="FDP not supported")
def test_fdp(lldpd, lldpcli, links, namespaces):
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-f", "-ll", "-r")
    with namespaces(2):
        lldpd("-ff", "-ll")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.via"] == "FDP"
        assert out["lldp.eth0.chassis.local"] == "ns-2.example.com"
        assert out["lldp.eth0.chassis.name"] == "ns-2.example.com"
        assert out["lldp.eth0.chassis.descr"].startswith(
            "Linux running on Spectacular GNU/Linux 2016"
        )
        assert out["lldp.eth0.port.ifname"] == "eth1"
        assert out["lldp.eth0.port.descr"] == "eth1"


@pytest.mark.skipif("'CDP' not in config.lldpd.protocols", reason="CDP not supported")
@pytest.mark.skipif("'FDP' not in config.lldpd.protocols", reason="FDP not supported")
@pytest.mark.parametrize(
    "protocol, expected",
    [
        (None, ["CDPv2", "FDP", "LLDP"]),
        ("lldp", "LLDP"),
        ("cdpv2", "CDPv2"),
        ("fdp", "FDP"),
    ],
)
def test_protocol_filter(lldpd, lldpcli, links, namespaces, protocol, expected):
    """FDP is the last protocol and should be filtered like the others."""
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-c", "-f", "-H", "0", "-r")
    with namespaces(2):
        lldpd("-l", "-ccc", "-ff")
    with namespaces(1):
        command = ["show", "neighbors"]
        if protocol:
            command += ["protocol", protocol]
        out = lldpcli("-f", "keyvalue", *command)
        via = out["lldp.eth0.via"]
        assert (sorted(via) if isinstance(via, list) else via) == expected


@pytest.mark.skipif("'EDP' not in config.lldpd.protocols", reason="EDP not supported")
def test_edp(lldpd, lldpcli, links, namespaces):
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-e", "-ll", "-r")
    with namespaces(2):
        lldpd("-ee", "-ll")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.via"] == "EDP"
        assert out["lldp.eth0.chassis.mac"] == "00:00:00:00:00:02"
        assert out["lldp.eth0.chassis.name"] == "ns-2.example.com"
        assert out["lldp.eth0.chassis.descr"] == "EDP enabled device, version 7.6.4.99"
        assert out["lldp.eth0.port.ifname"] == "1/2"
        assert out["lldp.eth0.port.descr"] == "Slot 1 / Port 2"


@pytest.mark.skipif(
    "'SONMP' not in config.lldpd.protocols", reason="SONMP not supported"
)
def test_sonmp(lldpd, lldpcli, links, namespaces):
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-s", "-ll", "-r")
    with namespaces(2):
        with pyroute2.IPRoute() as ipr:
            idx = ipr.link_lookup(ifname="eth1")[0]
            ipr.addr("add", index=idx, address="192.168.14.2", prefixlen=24)
        lldpd("-ss", "-ll")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.via"] == "SONMP"
        assert out["lldp.eth0.chassis.name"] == "192.168.14.2"
        assert out["lldp.eth0.chassis.descr"] == "unknown (via SONMP)"
        port = out["lldp.eth0.port.local"][-1]
        assert out["lldp.eth0.port.local"] == "00-00-0{}".format(port)
        assert out["lldp.eth0.port.descr"] == "port {}".format(port)


@pytest.mark.parametrize("args", [(), ("-c",)])
def test_lldp_not_counted_as_dropped(lldpd, lldpcli, links, namespaces, args):
    """Received LLDPDUs should not be counted as rx_dropped, even when an
    ingress qdisc is attached to the interface."""
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        ipr = pyroute2.IPRoute()
        idx = ipr.link_lookup(ifname="eth0")[0]
        ipr.tc("add", "clsact", idx)
        lldpd("-r", *args)
    with namespaces(2):
        lldpd()
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors")
        assert out["lldp.eth0.chassis.name"] == "ns-2.example.com"
        stats = ipr.get_links(idx)[0].get_attr("IFLA_STATS64")
        assert stats["rx_dropped"] == 0


@pytest.mark.skipif("'MNDP' not in config.lldpd.protocols", reason="MNDP not supported")
@pytest.mark.skipif("'CDP' not in config.lldpd.protocols", reason="CDP not supported")
def test_smart_filter_mndp(lldpd, lldpcli, links, namespaces):
    """MNDP is receive-only and should not be selected by the smart filter.

    With two CDP neighbors and one MNDP neighbor on the same port, the
    smart filter would select MNDP (the protocol with the fewest
    neighbors), hide the CDP neighbors and stop sending CDP.
    """
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-c", "-t")
    with namespaces(2):
        lldpd("-c", "-ll", "-r")

    def cdp_frame(src, device, port):
        payload = struct.pack("!BBH", 2, 180, 0)
        for tlv_type, value in (
            (0x0001, device),  # Device ID
            (0x0003, port),  # Port ID
            (0x0004, struct.pack("!I", 0x09)),  # Capabilities
            (0x0005, b"RouterOS"),  # Software
        ):
            payload += struct.pack("!HH", tlv_type, len(value) + 4) + value
        llc = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"
        return scapy.all.Ether(
            src=src, dst="01:00:0c:cc:cc:cc", type=len(llc) + len(payload)
        ) / scapy.all.Raw(llc + payload)

    with namespaces(2):
        for frame in (
            cdp_frame("04:fe:7f:00:00:01", b"router1", b"ether1"),
            cdp_frame("04:fe:7f:00:00:02", b"router2", b"ether1"),
        ):
            scapy.all.sendp(frame, iface="eth1", verbose=False)
        pytest.helpers.send_pcap("data/css326.pcap", "eth1")
        time.sleep(2)
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors")
        assert out["lldp.eth0.via"] == ["CDPv2", "CDPv2"]
        assert out["lldp.eth0.chassis.name"] == ["router1", "router2"]
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "hidden")
        assert "MNDP" in out["lldp.eth0.via"]
    with namespaces(2):
        out = lldpcli("-f", "keyvalue", "show", "neighbors")
        assert out["lldp.eth1.via"] == "CDPv2"


def mndp_message(mac, identity=None, ipv6=None, ttl=None):
    """Build an MNDP message without IPv4 address. Without identity, build a
    shutdown message."""
    tlvs = [(1, bytes.fromhex(mac.replace(":", "")))]  # MAC address
    if identity:
        tlvs.append((5, identity))  # Identity
        tlvs.append((16, b"ether1"))  # Interface name
    if ttl is not None:
        tlvs.append((19, bytes([ttl])))  # TTL
    if ipv6:
        tlvs.append((15, ipv6))  # IPv6 address
    message = struct.pack("!HH", 0, 1)
    for tlv_type, value in tlvs:
        message += struct.pack("!HH", tlv_type, len(value)) + value
    return message


def mndp_ipv4_frame(mac, message):
    return (
        scapy.all.Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / scapy.all.IP(src="192.0.2.6", dst="255.255.255.255")
        / scapy.all.UDP(sport=5678, dport=5678)
        / scapy.all.Raw(message)
    )


def mndp_ipv6_frame(mac, message, port=5678):
    return (
        scapy.all.Ether(src=mac, dst="33:33:00:00:00:01")
        / scapy.all.IPv6(src="fe80::1", dst="ff02::1")
        / scapy.all.UDP(sport=port, dport=port)
        / scapy.all.Raw(message)
    )


@pytest.mark.skipif("'MNDP' not in config.lldpd.protocols", reason="MNDP not supported")
def test_mndp_ipv6(lldpd, lldpcli, links, namespaces):
    """A device on an IPv6-only network sends MNDP only to ff02::1."""
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-t", "-r")
    with namespaces(2):
        ipv6 = socket.inet_pton(socket.AF_INET6, "2001:db8::4")
        for frame in (
            mndp_ipv6_frame(
                "00:00:5e:00:53:04",
                mndp_message("00:00:5e:00:53:04", b"ipv6-only", ipv6),
            ),
            # Not to the MNDP port
            mndp_ipv6_frame(
                "00:00:5e:00:53:05",
                mndp_message("00:00:5e:00:53:05", b"other-port"),
                port=5679,
            ),
        ):
            scapy.all.sendp(frame, iface="eth1", verbose=False)
        time.sleep(2)
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.via"] == "MNDP"
        assert out["lldp.eth0.chassis.mac"] == "00:00:5e:00:53:04"
        assert out["lldp.eth0.chassis.name"] == "ipv6-only"
        assert out["lldp.eth0.chassis.mgmt-ip"] == "2001:db8::4"
        assert out["lldp.eth0.port.ifname"] == "ether1"


@pytest.mark.skipif("'MNDP' not in config.lldpd.protocols", reason="MNDP not supported")
def test_mndp_ipv4_ipv6_copies(lldpd, lldpcli, links, namespaces):
    """The IPv4 address should be kept when a message is received over IPv4 and
    IPv6 and does not contain the IPv4 address."""
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-t", "-r")
    with namespaces(2):
        mac = "00:00:5e:00:53:06"
        message = mndp_message(mac, b"dual-stack")
        for frame in (mndp_ipv4_frame(mac, message), mndp_ipv6_frame(mac, message)):
            scapy.all.sendp(frame, iface="eth1", verbose=False)
        time.sleep(2)
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.chassis.name"] == "dual-stack"
        assert out["lldp.eth0.chassis.mgmt-ip"] == "192.0.2.6"


@pytest.mark.skipif("'MNDP' not in config.lldpd.protocols", reason="MNDP not supported")
def test_mndp_ttl(lldpd, lldpcli, links, namespaces):
    """The TTL of the message is used and a TTL of 0 removes the neighbor."""
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-t", "-r")
    with namespaces(2):
        for mac, identity, ttl in (
            ("00:00:5e:00:53:07", b"shutdown", 121),
            ("00:00:5e:00:53:08", b"short-ttl", 3),
            ("00:00:5e:00:53:09", b"no-ttl", None),
        ):
            scapy.all.sendp(
                mndp_ipv4_frame(mac, mndp_message(mac, identity, ttl=ttl)),
                iface="eth1",
                verbose=False,
            )
        time.sleep(1)
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.chassis.name"] == ["shutdown", "short-ttl", "no-ttl"]
        assert out["lldp.eth0.port.ttl"] == ["121", "3", "180"]
    with namespaces(2):
        # Shutdown, sent over IPv4 and IPv6
        mac = "00:00:5e:00:53:07"
        message = mndp_message(mac, ttl=0)
        for frame in (mndp_ipv4_frame(mac, message), mndp_ipv6_frame(mac, message)):
            scapy.all.sendp(frame, iface="eth1", verbose=False)
        time.sleep(4)
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors")
        assert out["lldp.eth0.chassis.name"] == "no-ttl"
