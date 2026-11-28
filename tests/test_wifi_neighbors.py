import asyncio
from unittest.mock import patch
import app


def test_wifi_station_mapping():
    async def command(*args):
        if args == ('iw', 'dev'):
            return 'phy#0\n Interface wlan0\n type AP\n Interface wlan1\n type managed\nphy#1\n Interface wlan2\n type AP\n'
        if args[2] == 'wlan0':
            return 'Station AA:BB:CC:DD:EE:FF (on wlan0)\n'
        if args[2] == 'wlan2':
            raise RuntimeError('unavailable')
        raise AssertionError('client interface queried')
    with patch.object(app, 'run_command', command):
        assert asyncio.run(app.get_wifi_station_interfaces()) == {'aa:bb:cc:dd:ee:ff': ['wlan0']}


def test_wifi_missing_iw():
    async def command(*args):
        raise FileNotFoundError('iw')
    with patch.object(app, 'run_command', command):
        assert asyncio.run(app.get_wifi_station_interfaces()) == {}
