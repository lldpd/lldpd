import pytest


def test_cisco_sg200(request, lldpd1, lldpcli, namespaces):
    with namespaces(2):
        pytest.helpers.send_pcap("data/sg200.pcap", "eth1")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.age"].startswith("0 day, 00:00:")
        del out["lldp.eth0.age"]
        expected = {
            "lldp.eth0.via": "LLDP",
            "lldp.eth0.rid": "1",
            "lldp.eth0.chassis.mac": "00:35:35:35:35:35",
            "lldp.eth0.port.ttl": "120",
            "lldp.eth0.port.ifname": "g1",
        }
        if "Dot3" in request.config.lldpd.features:
            expected.update(
                {
                    "lldp.eth0.port.auto-negotiation.supported": "yes",
                    "lldp.eth0.port.auto-negotiation.enabled": "yes",
                    "lldp.eth0.port.auto-negotiation.1000Base-T.hd": "no",
                    "lldp.eth0.port.auto-negotiation.1000Base-T.fd": "yes",
                    "lldp.eth0.port.auto-negotiation.current": "unknown",
                }
            )
        if "LLDP-MED" in request.config.lldpd.features:
            expected.update(
                {
                    "lldp.eth0.lldp-med.device-type": "Network Connectivity Device",
                    "lldp.eth0.lldp-med.Capabilities.available": "yes",
                    "lldp.eth0.lldp-med.Policy.available": "yes",
                    "lldp.eth0.lldp-med.Location.available": "yes",
                    "lldp.eth0.lldp-med.MDI/PSE.available": "yes",
                    "lldp.eth0.lldp-med.Inventory.available": "yes",
                    "lldp.eth0.lldp-med.Civic address.country": "DE",
                    "lldp.eth0.lldp-med.Civic address.city": "Berlin",
                    "lldp.eth0.lldp-med.Civic address.street": "Karl-Liebknecht-Strase",
                    "lldp.eth0.lldp-med.Civic address.building": "42",
                    "lldp.eth0.lldp-med.inventory.hardware": "V02",
                    "lldp.eth0.lldp-med.inventory.software": "1.0.8.3",
                    "lldp.eth0.lldp-med.inventory.firmware": "1.0.8.3",
                    "lldp.eth0.lldp-med.inventory.serial": "XXX11111ZZZ",
                    "lldp.eth0.lldp-med.inventory.manufacturer": "0xbc00",
                    "lldp.eth0.lldp-med.inventory.model": "SG 200-08P",
                    "lldp.eth0.lldp-med.inventory.asset": "1",
                }
            )
        assert out == expected


@pytest.mark.skipif("'Dot3' not in config.lldpd.features", readon="Dot3 not supported")
def test_8023bt(lldpd1, lldpcli, namespaces):
    with namespaces(2):
        pytest.helpers.send_pcap("data/8023bt.pcap", "eth1")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        for k in list(out.keys()):
            if not k.startswith("lldp.eth0.port.power."):
                del out[k]
        assert out == {
            "lldp.eth0.port.power.supported": "yes",
            "lldp.eth0.port.power.enabled": "yes",
            "lldp.eth0.port.power.paircontrol": "yes",
            "lldp.eth0.port.power.device-type": "PSE",
            "lldp.eth0.port.power.pairs": "signal",
            "lldp.eth0.port.power.class": "class 4",
            "lldp.eth0.port.power.power-type": "2",
            "lldp.eth0.port.power.source": "PSE",
            "lldp.eth0.port.power.priority": "low",
            "lldp.eth0.port.power.requested": "71000",
            "lldp.eth0.port.power.allocated": "51000",
            "lldp.eth0.port.power.requested-a": "35500",
            "lldp.eth0.port.power.requested-b": "35500",
            "lldp.eth0.port.power.allocated-a": "25500",
            "lldp.eth0.port.power.allocated-b": "25500",
            "lldp.eth0.port.power.pse-powering-status": "4-pair powering dual-signature PD",
            "lldp.eth0.port.power.pd-powering-status": "unknown",
            "lldp.eth0.port.power.pd-4pid": "PD does not support powering both modes",
            "lldp.eth0.port.power.power-pairs-ext": "both alternatives",
            "lldp.eth0.port.power.power-class-ext-a": "class 4",
            "lldp.eth0.port.power.power-class-ext-b": "class 4",
            "lldp.eth0.port.power.power-class-ext": "dual-signature PD",
            "lldp.eth0.port.power.power-type-ext": "type 3 PSE",
            "lldp.eth0.port.power.pd-load": (
                "PD is single- or dual-signature and power "
                "is not electrically isolated"
            ),
            "lldp.eth0.port.power.max-power": "51000",
        }


@pytest.mark.skipif(
    "'LLDP-MED' not in config.lldpd.features", readon="LLDP-MED not supported"
)
def test_med_loc_malformed(lldpd1, lldpcli, namespaces):
    with namespaces(2):
        pytest.helpers.send_pcap("data/med-loc-malformed.pcap", "eth1")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        for k in list(out.keys()):
            if not k.startswith("lldp.eth0.lldp-med."):
                del out[k]
        assert out == {
            "lldp.eth0.lldp-med.device-type": "Communication Device Endpoint (Class III)",
            "lldp.eth0.lldp-med.Capabilities.available": "yes",
            "lldp.eth0.lldp-med.Policy.available": "yes",
            "lldp.eth0.lldp-med.Location.available": "yes",
            "lldp.eth0.lldp-med.Inventory.available": "yes",
            "lldp.eth0.lldp-med.policy.apptype": "Voice",
            "lldp.eth0.lldp-med.policy.defined": "yes",
            "lldp.eth0.lldp-med.policy.priority": "Best effort",
            "lldp.eth0.lldp-med.policy.pcp": "0",
            "lldp.eth0.lldp-med.policy.dscp": "0",
            "lldp.eth0.lldp-med.Civic address.country": "F5",
            # Truncated
        }


@pytest.mark.skipif("'MNDP' not in config.lldpd.protocols", reason="MNDP not supported")
def test_mikrotik_css326(lldpd, lldpcli, links, namespaces):
    # SwOS 2.20, sends neither its interface name nor its IP address
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-t", "-r")
    with namespaces(2):
        pytest.helpers.send_pcap("data/css326.pcap", "eth1")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.age"].startswith("0 day, 00:00:")
        del out["lldp.eth0.age"]
        assert out == {
            "lldp.eth0.via": "MNDP",
            "lldp.eth0.rid": "1",
            "lldp.eth0.chassis.mac": "00:00:5e:00:53:02",
            "lldp.eth0.chassis.name": "MikroTik",
            "lldp.eth0.chassis.descr": "MikroTik 2.20 (CSS326-24G-2S+)",
            "lldp.eth0.chassis.mgmt-ip": "192.0.2.2",
            "lldp.eth0.port.mac": "00:00:5e:00:53:02",
            "lldp.eth0.port.ttl": "180",
        }


@pytest.mark.skipif("'MNDP' not in config.lldpd.protocols", reason="MNDP not supported")
def test_mikrotik_crs112(lldpd, lldpcli, links, namespaces):
    # RouterOS 7.25.3
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        lldpd("-t", "-r")
    with namespaces(2):
        pytest.helpers.send_pcap("data/crs112.pcap", "eth1")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.age"].startswith("0 day, 00:00:")
        del out["lldp.eth0.age"]
        assert out == {
            "lldp.eth0.via": "MNDP",
            "lldp.eth0.rid": "1",
            "lldp.eth0.chassis.mac": "00:00:5e:00:53:01",
            "lldp.eth0.chassis.name": "MikroTik",
            "lldp.eth0.chassis.descr": (
                "MikroTik 7.25.3 2026-12-07 12:09:26 (CRS112-8P-4S)"
            ),
            "lldp.eth0.chassis.mgmt-ip": "192.0.2.1",
            "lldp.eth0.port.ifname": "bridge/ether1",
            "lldp.eth0.port.ttl": "121",
        }
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "protocol", "mndp")
        assert out["lldp.eth0.via"] == "MNDP"
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "protocol", "fdp")
        assert out == {}


@pytest.mark.skipif("'MNDP' not in config.lldpd.protocols", reason="MNDP not supported")
def test_mikrotik_mndp_disabled(lldpd1, lldpcli, namespaces):
    with namespaces(2):
        pytest.helpers.send_pcap("data/css326.pcap", "eth1")
    with namespaces(1):
        out = lldpcli("-f", "keyvalue", "show", "neighbors")
        assert out == {}
