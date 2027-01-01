import pytest
import wireless_manager as wm


def test_client_dhcp():
    cfg = wm.validate('wlan0', {'mode': 'client', 'ssid': 'home', 'password': '12345678'})
    assert 'DHCP=ipv4' in wm._networkd_config('wlan0', cfg)


def test_client_static():
    cfg = wm.validate('wlan0', {'mode': 'client', 'ssid': 'home', 'password': '12345678',
                               'address_mode': 'static', 'address': '192.168.5.2/24',
                               'gateway': '192.168.5.1', 'dns': '1.1.1.1 8.8.8.8'})
    conf = wm._networkd_config('wlan0', cfg)
    assert 'Address=192.168.5.2/24' in conf and 'Gateway=192.168.5.1' in conf


def test_client_bridge_no_ip():
    cfg = wm.validate('wlan0', {'mode': 'client', 'ssid': 'home', 'password': '12345678',
                               'bridge': 'lan0', 'address_mode': 'dhcp'})
    conf = wm._networkd_config('wlan0', cfg)
    assert 'Bridge=lan0' in conf and 'DHCP=no' in conf and 'IPv6AcceptRA=no' in conf


def test_bad_static_ip():
    with pytest.raises(ValueError):
        wm.validate('wlan0', {'mode': 'client', 'ssid': 'home', 'password': '12345678',
                              'address_mode': 'static', 'address': 'invalid'})

@pytest.mark.parametrize('address_mode,expected', [('dhcp','DHCP=ipv4'), ('static','Address=192.168.9.2/24'), ('none','LinkLocalAddressing=no')])
def test_ap_ip_modes(address_mode, expected):
    cfg = wm.validate('wlan0', {'mode':'access_point','ssid':'test-ap','password':'12345678',
                                'band':'2.4','channel':6,'address_mode':address_mode,
                                'address':'192.168.9.2/24'})
    assert expected in wm._networkd_config('wlan0', cfg)


def test_ap_bridge_no_ip_and_no_4addr_requirement():
    cfg = wm.validate('wlan0', {'mode':'access_point','ssid':'test-ap','password':'12345678',
                                'bridge':'lan0','address_mode':'dhcp'})
    assert cfg['address_mode'] == 'none'
    assert 'Bridge=lan0' in wm._networkd_config('wlan0', cfg)
    assert 'DHCP=no' in wm._networkd_config('wlan0', cfg)
