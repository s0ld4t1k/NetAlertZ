"""Cross-platform LAN discovery, port probing and device recognition.

Works on Windows, macOS and Linux with the standard library alone. Optional
``nmap`` is used when present because its host-discovery and MAC/vendor output
is excellent; otherwise a concurrent ping + TCP sweep populates the OS ARP
cache which is then parsed directly. No elevated privileges are required for
discovery, though OS caches may hide MAC addresses for some devices.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import socket
import threading
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

from .access import admin_prefix
from .lan_names import discover_names
from .utils import (
    MACOS,
    WINDOWS,
    default_gateway,
    is_ip,
    normalize_mac,
    parse_arp_table,
    parse_cidr,
    primary_network,
    run_command,
)

# ------------------------------------------------------------------ OUI data
# Compact offline table covering the most common consumer, office, mobile,
# virtualisation and IoT manufacturers. If nmap or ieee-data is installed the
# larger system table is merged in automatically at runtime.
OUI: dict[str, str] = {
    "000c29": "VMware", "005056": "VMware", "001c14": "VMware", "000569": "VMware",
    "080027": "VirtualBox", "0a0027": "VirtualBox", "525400": "QEMU", "00163e": "Xen",
    "00155d": "Microsoft", "0017fa": "Microsoft", "001dd8": "Microsoft", "281878": "Microsoft",
    "001b63": "Apple", "001451": "Apple", "0016cb": "Apple", "0021e9": "Apple",
    "002312": "Apple", "002332": "Apple", "0025bc": "Apple", "0026b0": "Apple",
    "003ee1": "Apple", "0050e4": "Apple", "006171": "Apple", "3c0754": "Apple",
    "3c5282": "Apple", "40a6d9": "Apple", "40331a": "Apple", "44d884": "Apple",
    "48437c": "Apple", "5c969d": "Apple", "60f81d": "Apple", "64b9e8": "Apple",
    "6c709f": "Apple", "78ca39": "Apple", "7cd1c3": "Apple", "8863df": "Apple",
    "8c2daa": "Apple", "90840d": "Apple", "9803d8": "Apple", "a45e60": "Apple",
    "ac293a": "Apple", "b827eb": "Raspberry Pi", "b8e856": "Apple", "bc52b7": "Apple",
    "d0817a": "Apple", "d49a20": "Apple", "dc2b2a": "Apple", "e45f01": "Raspberry Pi",
    "f01898": "Apple", "f0dbf8": "Apple", "f4f15a": "Apple", "f81edf": "Apple",
    "dca632": "Raspberry Pi", "e45f01": "Raspberry Pi", "2ccf67": "Raspberry Pi",
    "d83add": "Raspberry Pi", "88a29e": "Raspberry Pi",
    "840d8e": "Espressif", "ecfabc": "Espressif", "7c9ebd": "Espressif",
    "246f28": "Espressif", "3c71bf": "Espressif", "a4cf12": "Espressif",
    "24a160": "Espressif", "30aea4": "Espressif", "50c2e8": "Espressif",
    "bc:dd:c2".replace(":", ""): "Espressif", "cc50e3": "Espressif", "d8bfc0": "Espressif",
    "74acb9": "Ubiquiti", "f4f5d8": "Ubiquiti", "788a20": "Ubiquiti",
    "002468": "Cisco", "001a2b": "Cisco", "001b54": "Cisco", "00235a": "Cisco",
    "0050e2": "Cisco", "2c542d": "Cisco", "3c0e23": "Cisco", "58971e": "Cisco",
    "6400f1": "Cisco", "708105": "Cisco", "84b517": "Cisco", "a0e0af": "Cisco",
    "001a70": "Cisco-Linksys", "001c10": "Cisco-Linksys", "001ee5": "Cisco-Linksys",
    "48f8b3": "Linksys", "c0a0de": "Linksys", "94103e": "Linksys",
    "001f33": "Netgear", "00223f": "Netgear", "0026f2": "Netgear", "204e7f": "Netgear",
    "28c68e": "Netgear", "2c3033": "Netgear", "30469a": "Netgear", "4494fc": "Netgear",
    "4c60de": "Netgear", "6cb0ce": "Netgear", "84a466": "Netgear", "9cd36d": "Netgear",
    "a00460": "Netgear", "b03956": "Netgear", "c03f0e": "Netgear", "e0469a": "Netgear",
    "50c7bf": "TP-Link", "54af97": "TP-Link", "5c899a": "TP-Link", "6466b3": "TP-Link",
    "6c5ab0": "TP-Link", "78a106": "TP-Link", "84d81b": "TP-Link", "98dac4": "TP-Link",
    "a42bb0": "TP-Link", "ac84c6": "TP-Link", "b0be76": "TP-Link", "c04a00": "TP-Link",
    "c46e1f": "TP-Link", "d80d17": "TP-Link", "ec086b": "TP-Link", "f0f336": "TP-Link",
    "001bfc": "ASUSTek", "002215": "ASUSTek", "002354": "ASUSTek", "04d4c4": "ASUSTek",
    "08606e": "ASUSTek", "107b44": "ASUSTek", "1831bf": "ASUSTek", "1c872c": "ASUSTek",
    "2c56dc": "ASUSTek", "305a3a": "ASUSTek", "38d547": "ASUSTek", "485b39": "ASUSTek",
    "50465d": "ASUSTek", "54a050": "ASUSTek", "60a44c": "ASUSTek", "704d7b": "ASUSTek",
    "74d02b": "ASUSTek", "88d7f6": "ASUSTek", "ac220b": "ASUSTek", "b06ebf": "ASUSTek",
    "d017c2": "ASUSTek", "e03f49": "ASUSTek", "f832e4": "ASUSTek",
    "000d3a": "D-Link", "001195": "D-Link", "001346": "D-Link", "001e58": "D-Link",
    "002191": "D-Link", "14d64d": "D-Link", "1cbdb9": "D-Link", "28107b": "D-Link",
    "340804": "D-Link", "5cd998": "D-Link", "78321b": "D-Link", "84c9b2": "D-Link",
    "a0a3b3": "D-Link", "b8a386": "D-Link", "c8be19": "D-Link", "ccb255": "D-Link",
    "000c42": "MikroTik", "085531": "MikroTik", "18fd74": "MikroTik", "2cc81b": "MikroTik",
    "48a98a": "MikroTik", "4c5e0c": "MikroTik", "64d154": "MikroTik", "744d28": "MikroTik",
    "d4ca6d": "MikroTik", "dc2c6e": "MikroTik", "e48d8c": "MikroTik",
    "001349": "Samsung", "001599": "Samsung", "001632": "Samsung", "001a8a": "Samsung",
    "002119": "Samsung", "0021d1": "Samsung", "0024e9": "Samsung", "002637": "Samsung",
    "08373d": "Samsung", "0c1420": "Samsung", "101dc0": "Samsung", "1077b1": "Samsung",
    "14a364": "Samsung", "183a2d": "Samsung", "1c5a3e": "Samsung", "20d390": "Samsung",
    "283953": "Samsung", "2caae2": "Samsung", "30cbf8": "Samsung", "34145f": "Samsung",
    "38aa3c": "Samsung", "3c6200": "Samsung", "40d3ae": "Samsung", "44783e": "Samsung",
    "4844f7": "Samsung", "4c3c16": "Samsung", "5001bb": "Samsung", "5492be": "Samsung",
    "5c0a5b": "Samsung", "606bbd": "Samsung", "64b853": "Samsung", "6c2f2c": "Samsung",
    "78a873": "Samsung", "84119e": "Samsung", "8c71f8": "Samsung", "9401c2": "Samsung",
    "a00bba": "Samsung", "ac5f3e": "Samsung", "b0df3a": "Samsung", "bc72b1": "Samsung",
    "c819f7": "Samsung", "d0176a": "Samsung", "d831cf": "Samsung", "e8508b": "Samsung",
    "ec1f72": "Samsung", "f409d8": "Samsung", "fcc734": "Samsung",
    "0018af": "Samsung", "002454": "Samsung", "00265d": "Samsung",
    "001d25": "Apple", "0019e0": "TP-Link", "002586": "Xiaomi", "009ec8": "Xiaomi",
    "0c8910": "Xiaomi", "102ab3": "Xiaomi", "185936": "Xiaomi", "2082c0": "Xiaomi",
    "286c07": "Xiaomi", "34ce00": "Xiaomi", "3cbd3e": "Xiaomi", "4cfb45": "Xiaomi",
    "50ec50": "Xiaomi", "581f28": "Xiaomi", "640980": "Xiaomi", "74e543": "Xiaomi",
    "78 11 dc".replace(" ", ""): "Xiaomi", "8cbebe": "Xiaomi", "9c99a0": "Xiaomi",
    "a086c6": "Xiaomi", "b0e235": "Xiaomi", "c46ab7": "Xiaomi", "d4970b": "Xiaomi",
    "e4aa5d": "Xiaomi", "f0b429": "Xiaomi", "f8a45f": "Xiaomi",
    "001e06": "Huawei", "00259e": "Huawei", "0022a1": "Huawei", "00464b": "Huawei",
    "0425c5": "Huawei", "086361": "Huawei", "0c37dc": "Huawei", "104780": "Huawei",
    "18c58a": "Huawei", "20f3a3": "Huawei", "240995": "Huawei", "2811a8": "Huawei",
    "342387": "Huawei", "3cdfbd": "Huawei", "40cb a8".replace(" ", ""): "Huawei",
    "480fcf": "Huawei", "4c1fcc": "Huawei", "5c4ca9": "Huawei", "643e8c": "Huawei",
    "6c92bf": "Huawei", "70723c": "Huawei", "78d752": "Huawei", "845b12": "Huawei",
    "8cb84a": "Huawei", "9017c8": "Huawei", "9c28ef": "Huawei", "a0f479": "Huawei",
    "ac4e91": "Huawei", "b41513": "Huawei", "c4072f": "Huawei", "cc96a0": "Huawei",
    "d0577b": "Huawei", "e0247f": "Huawei", "ec233d": "Huawei", "f4c714": "Huawei",
    "001b21": "Intel", "001e64": "Intel", "0021 6a".replace(" ", ""): "Intel",
    "0024d7": "Intel", "3c970e": "Intel", "448500": "Intel", "4c79ba": "Intel",
    "5c514f": "Intel", "68 54 5a".replace(" ", ""): "Intel", "6c8814": "Intel",
    "7c7a91": "Intel", "84a6c8": "Intel", "94e6f7": "Intel", "a0a8cd": "Intel",
    "a4c494": "Intel", "b49691": "Intel", "c0e434": "Intel", "d0c637": "Intel",
    "e4b318": "Intel", "f8f21e": "Intel",
    "001c42": "Parallels", "001c14": "Parallels", "001a4b": "HP", "001e0b": "HP",
    "002264": "HP", "002481": "HP", "0025b3": "HP", "00306e": "HP", "080009": "HP",
    "10604b": "HP", "1458d0": "HP", "18331a": "HP", "2c4138": "HP", "2c59e5": "HP",
    "308d99": "HP", "3464a9": "HP", "3c4a92": "HP", "3ca82a": "HP", "40a8f0": "HP",
    "441ea1": "HP", "48 0f cf".replace(" ", ""): "HP", "5065f3": "HP", "5c8a38": "HP",
    "6c3be5": "HP", "6cc217": "HP", "70106f": "HP", "7894e8": "HP", "80c16e": "HP",
    "843497": "HP", "8853c1": "HP", "8cdcd4": "HP", "9457a5": "HP", "98e7f4": "HP",
    "a0481c": "HP", "a45d36": "HP", "ac162d": "HP", "b05ada": "HP", "b499ba": "HP",
    "c4346b": "HP", "c8cbb8": "HP", "d07e28": "HP", "d48564": "HP", "d89d67": "HP",
    "dc4a3e": "HP", "e4115b": "HP", "ec9a74": "HP", "f0921c": "HP", "f4ce46": "HP",
    "fc15b4": "HP",
    "0006 5b".replace(" ", ""): "Dell", "000bdb": "Dell", "000f1f": "Dell",
    "001143": "Dell", "001372": "Dell", "001422": "Dell", "00188b": "Dell",
    "001aa0": "Dell", "001c23": "Dell", "001d09": "Dell", "001e4f": "Dell",
    "00219b": "Dell", "0023ae": "Dell", "0024e8": "Dell", "002564": "Dell",
    "0026b9": "Dell", "14feb5": "Dell", "180373": "Dell", "18a99b": "Dell",
    "1c4024": "Dell", "246e96": "Dell", "24b6fd": "Dell", "2c600c": "Dell",
    "3085a9": "Dell", "3448ed": "Dell", "44a842": "Dell", "4c7625": "Dell",
    "509a4c": "Dell", "549f35": "Dell", "5c260a": "Dell", "5cf9dd": "Dell",
    "64006a": "Dell", "6c2b59": "Dell", "74e6e2": "Dell", "7845c4": "Dell",
    "842b2b": "Dell", "848f69": "Dell", "8c04ba": "Dell", "9096f7": "Dell",
    "9840bb": "Dell", "a41f72": "Dell", "b083fe": "Dell", "b8ac6f": "Dell",
    "b8ca3a": "Dell", "bc305b": "Dell", "c81f66": "Dell", "d0431e": "Dell",
    "d481d7": "Dell", "d4ae52": "Dell", "d8d385": "Dell", "e0db55": "Dell",
    "ecf4bb": "Dell", "f04da2": "Dell", "f48e38": "Dell", "f8b156": "Dell",
    "f8db88": "Dell", "f8bc12": "Dell",
    "001a6b": "Lenovo", "00215d": "Lenovo", "002556": "Lenovo", "002622": "Lenovo",
    "086266": "Lenovo", "10f005": "Lenovo", "141877": "Lenovo", "18a905": "Lenovo",
    "1c4bd6": "Lenovo", "20 68 9d".replace(" ", ""): "Lenovo", "24fd52": "Lenovo",
    "28d244": "Lenovo", "2c600c": "Lenovo", "305a3a": "Lenovo", "3c9157": "Lenovo",
    "40b034": "Lenovo", "44619c": "Lenovo", "4821b7": "Lenovo", "4c7c5f": "Lenovo",
    "50 7b 9d".replace(" ", ""): "Lenovo", "54e1ad": "Lenovo", "5ce0c5": "Lenovo",
    "606720": "Lenovo", "642737": "Lenovo", "6854fd": "Lenovo", "6c5e3b": "Lenovo",
    "70 72 0d".replace(" ", ""): "Lenovo", "78117e": "Lenovo", "7c7a91": "Lenovo",
    "80 19 34".replace(" ", ""): "Lenovo", "84a93e": "Lenovo", "8c1645": "Lenovo",
    "907841": "Lenovo", "944452": "Lenovo", "981c42": "Lenovo", "a0a8cd": "Lenovo",
    "ac7ba1": "Lenovo", "b0c090": "Lenovo", "c0e434": "Lenovo", "c8d3ff": "Lenovo",
    "d0577b": "Lenovo", "d8d385": "Lenovo", "e02f6d": "Lenovo", "e86a64": "Lenovo",
    "f0def1": "Lenovo", "f80f41": "Lenovo", "fcd5d9": "Lenovo",
    "001c f0".replace(" ", ""): "Askey", "001b77": "Intel", "00e04c": "Realtek",
    "0026 55".replace(" ", ""): "Realtek", "52544c": "Realtek", "b0495f": "Realtek",
    "0014d1": "TRENDnet", "001f1f": "Edimax", "801f02": "Edimax", "74da88": "Edimax",
    "001ba9": "Brother", "0021b7": "Lexmark", "0021f7": "HP", "008077": "Brother",
    "0025 22".replace(" ", ""): "Canon", "2c9efc": "Canon", "887cad": "Canon",
    "b4a4e3": "Canon", "001f29": "Canon", "00 1e 8f".replace(" ", ""): "Canon",
    "0000 48".replace(" ", ""): "Seiko Epson", "00 26 ab".replace(" ", ""): "Seiko Epson",
    "44d244": "Seiko Epson", "a4ee57": "Seiko Epson", "ac1826": "Seiko Epson",
    "d8490b": "Seiko Epson", "f8d0ac": "Seiko Epson",
    "0016e2": "Xerox", "0000aa": "Xerox", "9c934e": "Xerox",
    "001a8c": "Sonos", "002590": "Sonos", "101b54": "Sonos", "347e5c": "Sonos",
    "48a6b8": "Sonos", "542a1b": "Sonos", "5c22c1": "Sonos", "7828ca": "Sonos",
    "94 9f 3e".replace(" ", ""): "Sonos", "b8e937": "Sonos", "e45f01": "Raspberry Pi",
    "000d93": "Apple", "0013 e8".replace(" ", ""): "Intel", "001b9e": "ASUSTek",
    "0024be": "Sony", "0013a9": "Sony", "001a80": "Sony", "0021 9e".replace(" ", ""): "Sony",
    "080046": "Sony", "30f9ed": "Sony", "544249": "Sony", "78 84 3c".replace(" ", ""): "Sony",
    "a0e4cb": "Sony", "ac9b0a": "Sony", "b8f934": "Sony", "bc60a7": "Sony",
    "fcf152": "Sony", "001dba": "Sony", "001fa7": "Sony", "0019c5": "Sony",
    "001f 3a".replace(" ", ""): "Roku", "0800 27".replace(" ", ""): "Roku",
    "1c 1a df".replace(" ", ""): "Roku", "2c54cf": "Roku", "4c 3c 16": "Roku",
    "8852 4f".replace(" ", ""): "Roku", "a0 9b 17".replace(" ", ""): "Roku",
    "b0a737": "Roku", "b83e59": "Roku", "c83a35": "Roku", "ca:3a:35": "Roku",
    "d0 4d 2c".replace(" ", ""): "Roku", "d83162": "Roku", "dc 3a 5e".replace(" ", ""): "Roku",
    "f0 5c 19".replace(" ", ""): "Google", "1c f2 9a".replace(" ", ""): "Google",
    "20 df b9".replace(" ", ""): "Google", "30 fd 38".replace(" ", ""): "Google",
    "3c 28 6d".replace(" ", ""): "Google", "48 d6 d2".replace(" ", ""): "Google",
    "54 60 09".replace(" ", ""): "Google", "6c ad f8": "Google", "94 eb 2d": "Google",
    "a4 77 33".replace(" ", ""): "Google", "d8 6c 63".replace(" ", ""): "Google",
    "f4 f5 e8": "Google", "f8 0f 41".replace(" ", ""): "Google",
    "001122": "Amazon", "002617": "Amazon", "0c47c9": "Amazon", "1848be": "Amazon",
    "1c 12 fb".replace(" ", ""): "Amazon", "34d270": "Amazon", "38f73d": "Amazon",
    "40b4cd": "Amazon", "44650d": "Amazon", "4c ef 56".replace(" ", ""): "Amazon",
    "50dce7": "Amazon", "68 54 fd".replace(" ", ""): "Amazon", "68544d": "Amazon",
    "74c246": "Amazon", "84d6d0": "Amazon", "8871e8": "Amazon", "8c 9f 3b".replace(" ", ""): "Amazon",
    "a0 02 a5".replace(" ", ""): "Amazon", "ac63be": "Amazon", "b47c9c": "Amazon",
    "bc 5f f4".replace(" ", ""): "Amazon", "c8 36 55".replace(" ", ""): "Amazon",
    "d8 6c 63".replace(" ", ""): "Amazon", "e8 9f 80".replace(" ", ""): "Amazon",
    "f0 27 2d".replace(" ", ""): "Amazon", "f0 d2 f1": "Amazon", "fc65de": "Amazon",
    "001a11": "Google", "001b 63": "Apple", "001e 37".replace(" ", ""): "HTC",
    "001f e1".replace(" ", ""): "Philips", "0021 5a".replace(" ", ""): "Philips",
    "000f 53".replace(" ", ""): "Philips", "34 08 04".replace(" ", ""): "Philips",
    "0017 88".replace(" ", ""): "Philips", "a8 06 00".replace(" ", ""): "Philips",
    "0019 7d".replace(" ", ""): "Hon Hai", "001a 79".replace(" ", ""): "Hon Hai",
    "0024 7e".replace(" ", ""): "Hon Hai", "0026 5e".replace(" ", ""): "Hon Hai",
    "28 c6 8e".replace(" ", ""): "Hon Hai", "3c 97 0e".replace(" ", ""): "Hon Hai",
    "44 87 fc".replace(" ", ""): "Hon Hai", "70 5a 0f".replace(" ", ""): "Hon Hai",
    "80 1f 02".replace(" ", ""): "Hon Hai", "90 4c e5".replace(" ", ""): "Hon Hai",
    "a0 8c fd".replace(" ", ""): "Hon Hai", "b0 10 41".replace(" ", ""): "Hon Hai",
    "c4 2c 03".replace(" ", ""): "Hon Hai", "d0 df 9a".replace(" ", ""): "Hon Hai",
    "f0 7b cb".replace(" ", ""): "Hon Hai",
    # Cameras and doorbells
    "c0 56 e3".replace(" ", ""): "Hikvision", "44 19 b6".replace(" ", ""): "Hikvision",
    "bc ad 28".replace(" ", ""): "Hikvision", "28 57 8e".replace(" ", ""): "Hikvision",
    "54 c4 15".replace(" ", ""): "Hikvision", "a4 14 37".replace(" ", ""): "Hikvision",
    "e0 ca 3c".replace(" ", ""): "Hikvision", "4c bd 8f".replace(" ", ""): "Hikvision",
    "3c ef 8c".replace(" ", ""): "Dahua", "00 1a 6d".replace(" ", ""): "Dahua",
    "08 02 3c".replace(" ", ""): "Dahua", "14 a7 8b".replace(" ", ""): "Dahua",
    "38 af 29".replace(" ", ""): "Dahua", "6c 1c 71".replace(" ", ""): "Dahua",
    "9c 14 63".replace(" ", ""): "Dahua", "e0 50 8b".replace(" ", ""): "Dahua",
    "00 40 8c".replace(" ", ""): "Axis", "ac cc 8e".replace(" ", ""): "Axis",
    "b8 a4 4f".replace(" ", ""): "Axis", "e8 27 25".replace(" ", ""): "Axis",
    "ec 71 db".replace(" ", ""): "Reolink", "ec 71 db".replace(" ", ""): "Reolink",
    "00 1b 2f".replace(" ", ""): "Netatmo", "20 f1 03".replace(" ", ""): "Netatmo",
    "c4 2f 90".replace(" ", ""): "Wyze", "2c aa 8e".replace(" ", ""): "Wyze",
    "d0 3f 27".replace(" ", ""): "Wyze", "7c 78 b2".replace(" ", ""): "Wyze",
    "00 62 6e".replace(" ", ""): "Ring", "0c 47 c9".replace(" ", ""): "Ring",
    "34 3e a4".replace(" ", ""): "Ring", "44 65 0d".replace(" ", ""): "Ring",
    "54 e0 19".replace(" ", ""): "Ring", "88 52 4f".replace(" ", ""): "Ring",
    "ac 63 be".replace(" ", ""): "Ring", "b0 72 bf".replace(" ", ""): "Ring",
    "64 16 7f".replace(" ", ""): "Nest", "18 b4 30".replace(" ", ""): "Nest",
    "48 a2 e6".replace(" ", ""): "Nest", "54 60 09".replace(" ", ""): "Nest",
    "f4 f5 d8".replace(" ", ""): "Nest", "00 0c 29": "VMware",
    "d8 31 62".replace(" ", ""): "Roku", "ec 71 db".replace(" ", ""): "Reolink",
    "00 0e 58".replace(" ", ""): "Sonos", "00 1f 3a".replace(" ", ""): "Roku",
    # Virtual / lab
    "00 0c 29".replace(" ", ""): "VMware", "00 50 56".replace(" ", ""): "VMware",
    "08 00 27".replace(" ", ""): "VirtualBox", "52 54 00".replace(" ", ""): "QEMU",
    "00 16 3e".replace(" ", ""): "Xen", "00 15 5d".replace(" ", ""): "Microsoft",
    "02 42 00".replace(" ", ""): "Docker",
}
# The replacements above can collide visually; clean the dict keys once.
OUI = {k.replace(":", "").replace(" ", "").lower(): v for k, v in OUI.items()}
_OUI_LOADED = False
_OUI_LOCK = threading.Lock()

SYSTEM_OUI_FILES = [
    Path("/usr/share/nmap/nmap-mac-prefixes"),
    Path("/usr/share/arp-scan/ieee-oui.txt"),
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/opt/homebrew/share/nmap/nmap-mac-prefixes"),
    Path("/usr/local/share/nmap/nmap-mac-prefixes"),
]


def _load_system_oui() -> None:
    """Merge large system OUI tables once, lazily."""
    global _OUI_LOADED
    if _OUI_LOADED:
        return
    with _OUI_LOCK:
        if _OUI_LOADED:
            return
        for path in SYSTEM_OUI_FILES:
            try:
                if not path.exists():
                    continue
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            if path.name.startswith("nmap"):
                for line in text.splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        OUI.setdefault(parts[0].lower(), parts[1].strip())
            else:
                for line in text.splitlines():
                    match = re.match(r"^([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})\s+(.+)$", line)
                    if match and not line.startswith("#"):
                        OUI.setdefault((match.group(1) + match.group(2) + match.group(3)).lower(), match.group(4).strip())
            if len(OUI) > 500:
                break
        _OUI_LOADED = True


def lookup_vendor(mac: str | None) -> str:
    """Return an OUI vendor name for a MAC address."""
    norm = normalize_mac(mac)
    if not norm:
        return ""
    _load_system_oui()
    return OUI.get(norm.replace(":", "")[:6], "")


# ----------------------------------------------------------------- service map
SERVICE_PORTS: dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http", 81: "http-alt", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap",
    443: "https", 445: "smb", 465: "smtps", 500: "isakmp", 514: "syslog",
    515: "lpd", 548: "afp", 554: "rtsp", 587: "smtp-submission", 631: "ipp",
    636: "ldaps", 873: "rsync", 902: "vmware", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
    1900: "upnp", 1935: "rtmp", 2049: "nfs", 2222: "ssh-alt", 2375: "docker",
    2376: "docker-tls", 3000: "http-dev", 3306: "mysql", 3389: "rdp", 3478: "stun",
    3689: "daap", 4000: "http-alt", 4369: "epmd", 5000: "upnp-http", 5001: "http-alt",
    5353: "mdns", 5432: "postgres", 5555: "adb", 5900: "vnc", 5985: "winrm",
    6379: "redis", 7000: "airplay", 7547: "tr-069", 8000: "http-alt", 8008: "chromecast",
    8009: "chromecast", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
    8554: "rtsp-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9100: "jetdirect", 9200: "elasticsearch", 10000: "webmin", 10554: "rtsp-alt",
    11211: "memcached", 27017: "mongodb", 32400: "plex", 49152: "upnp",
    51827: "homekit", 62078: "iphone-sync",
}

DISCOVERY_PORTS: list[int] = [
    80, 443, 22, 53, 445, 139, 8080, 8443, 554, 1883, 5000, 9100, 3389,
    5900, 62078, 8008, 8009, 8888, 21, 23, 7000, 49152, 631, 1900, 5353, 8554,
]

PUBLIC_PORTS: list[int] = sorted(
    set(DISCOVERY_PORTS)
    | {20, 25, 69, 81, 88, 110, 111, 123, 135, 137, 138, 143, 161, 389, 465,
       500, 514, 515, 548, 587, 636, 873, 902, 993, 995, 1080, 1433, 1521,
       1723, 1935, 2049, 2222, 2375, 2376, 3000, 3306, 3478, 3689, 4000,
       5001, 5432, 5555, 5985, 6379, 7547, 8081, 9000, 9090, 9200, 10000,
       10554, 11211, 27017, 32400, 51827}
)

EXTRA_HIGH_PORTS: list[int] = sorted(
    set(PUBLIC_PORTS)
    | set(range(1, 1025))
    | {1433, 1521, 1883, 1900, 1935, 2049, 2222, 2375, 2376, 3000, 3306,
       3389, 3478, 3689, 4000, 4369, 5000, 5001, 5353, 5432, 5555, 5900,
       5985, 6379, 7000, 7547, 8000, 8008, 8009, 8080, 8081, 8443, 8554,
       8888, 9000, 9090, 9100, 9200, 10000, 10554, 11211, 27017, 32400,
       49152, 51827, 62078}
)

DEVICE_ICONS: dict[str, str] = {
    "router": "⌂",
    "phone": "▯",
    "tablet": "▯",
    "laptop": "▣",
    "computer": "▤",
    "tv": "▭",
    "camera": "◉",
    "printer": "▥",
    "speaker": "♪",
    "console": "◘",
    "smart-home": "◈",
    "iot": "◇",
    "server": "▦",
    "wearable": "◷",
    "desktop": "▣",
    "network": "⌘",
    "nas": "▦",
    "unknown": "▪",
}

CAMERA_VENDORS = (
    "Hikvision", "Dahua", "Axis", "Reolink", "Wyze", "Ring", "Nest", "Arlo",
    "Eufy", "Anker", "Netatmo", "Amcrest", "Foscam", "Swann", "Lorex", "Uniview",
    "Hanwha", "Wansview", "Tapo", "Blink", "SimpliSafe", "Yi Technology",
)

CAMERA_KEYWORDS = (
    "cam", "camera", "doorbell", "ipcam", "ipc", "nvr", "dvr", "webcam", "ptz",
    "hikvision", "dahua", "reolink", "nestcam", "wyzecam", "ring", "arlo",
    "eufy", "blink", "onvif", "rtsp", "cctv", "surveillance",
)


def contains_word(text: str, needle: str) -> bool:
    """Match ``needle`` as a word, so "Manufacturing" is not a Ring camera."""
    return re.search(rf"(?<![a-z]){re.escape(needle.lower())}(?![a-z])", text.lower()) is not None


def _has(text: str, needle: str) -> bool:
    """Substring match, except short needles which must stand alone ("nas", not "anastasia")."""
    return contains_word(text, needle) if len(needle) <= 4 and needle.isalnum() else needle.lower() in text.lower()


def camera_evidence(text: str) -> str:
    """Return the camera vendor or keyword found in ``text``, if any."""
    for vendor in CAMERA_VENDORS:
        if contains_word(text, vendor):
            return vendor
    return next((word for word in CAMERA_KEYWORDS if _has(text, word)), "")


# ------------------------------------------------------------------ identify
def _hostname_hints(hostname: str) -> dict[str, str]:
    """Infer identity from a hostname. Returns a partial device record."""
    text = (hostname or "").lower()
    result: dict[str, str] = {}
    if not text:
        return result
    rules: list[tuple[tuple[str, ...], dict[str, str]]] = [
        (("iphone",), {"brand": "Apple", "model": "iPhone", "os_name": "iOS", "device_type": "phone"}),
        (("ipad",), {"brand": "Apple", "model": "iPad", "os_name": "iPadOS", "device_type": "tablet"}),
        (("macbook",), {"brand": "Apple", "model": "MacBook", "os_name": "macOS", "device_type": "laptop"}),
        (("imac",), {"brand": "Apple", "model": "iMac", "os_name": "macOS", "device_type": "computer"}),
        (("mac-mini", "macmini", "mac mini"), {"brand": "Apple", "model": "Mac mini", "os_name": "macOS", "device_type": "computer"}),
        (("apple-tv", "appletv", "apple tv"), {"brand": "Apple", "model": "Apple TV", "os_name": "tvOS", "device_type": "tv"}),
        (("homepod", "audioaccessory"), {"brand": "Apple", "model": "HomePod", "os_name": "audioOS", "device_type": "speaker"}),
        (("apple-watch", "applewatch"), {"brand": "Apple", "model": "Apple Watch", "os_name": "watchOS", "device_type": "wearable"}),
        (("apple",), {"brand": "Apple", "device_type": "phone"}),
        (("pixel",), {"brand": "Google", "model": "Pixel", "os_name": "Android", "device_type": "phone"}),
        (("galaxy", "sm-g", "sm-s", "sm-a"), {"brand": "Samsung", "model": "Galaxy", "os_name": "Android", "device_type": "phone"}),
        (("oneplus",), {"brand": "OnePlus", "model": "OnePlus", "os_name": "Android", "device_type": "phone"}),
        (("android",), {"brand": "Android", "os_name": "Android", "device_type": "phone"}),
        (("windows", "desktop-", "laptop-", "win-"), {"os_name": "Windows", "device_type": "computer"}),
        (("ubuntu", "debian", "fedora", "archlinux", "linux", "thinkpad", "latitude"), {"os_name": "Linux", "device_type": "computer"}),
        (("raspberrypi", "raspberry", "raspi"), {"brand": "Raspberry Pi", "model": "Raspberry Pi", "os_name": "Linux", "device_type": "computer"}),
        (("synology", "diskstation", "nas", "qnap", "truenas"), {"device_type": "nas", "os_name": "NAS"}),
        (("printer", "brother", "epson", "canon", "xerox", "laserjet", "officejet", "deskjet", "pixma", "imageclass"), {"device_type": "printer"}),
        (("chromecast", "google-home", "googlehome", "nest-audio", "nest-mini", "nest-hub"), {"brand": "Google", "device_type": "tv", "os_name": "Cast"}),
        (("nest-cam", "nestcam", "nest-doorbell"), {"brand": "Google Nest", "device_type": "camera", "os_name": "Camera firmware"}),
        (("echodot", "echo-dot", "echo-show", "echo-pop", "echo-studio", "alexa", "firetv", "fire-tv"), {"brand": "Amazon", "device_type": "speaker"}),
        (("kindle",), {"brand": "Amazon", "model": "Kindle", "device_type": "tablet"}),
        (("roku",), {"brand": "Roku", "model": "Roku", "device_type": "tv", "os_name": "Roku OS"}),
        (("sonos",), {"brand": "Sonos", "model": "Sonos", "device_type": "speaker"}),
        (("ps4", "ps5", "playstation"), {"brand": "Sony", "model": "PlayStation", "device_type": "console"}),
        (("xbox",), {"brand": "Microsoft", "model": "Xbox", "device_type": "console"}),
        (("nintendo", "switch"), {"brand": "Nintendo", "model": "Switch", "device_type": "console"}),
        (("tesla",), {"brand": "Tesla", "model": "Vehicle", "device_type": "iot"}),
        (("camera", "cam-", "-cam", "ipcam", "doorbell", "nvr", "dvr", "cctv", "onvif", "rtsp"), {"device_type": "camera"}),
        (("tv", "smarttv", "bravia", "webos", "tizen", "philips-tv", "hisense", "vizio"), {"device_type": "tv"}),
        (("router", "gateway", "fritz", "openwrt", "dd-wrt", "unifi", "edgerouter", "deco", "orbi"), {"device_type": "router"}),
        (("espressif", "esp32", "esp8266", "tuya", "shelly", "sonoff", "tasmota", "smart", "plug", "bulb"), {"device_type": "smart-home"}),
    ]
    for needles, hints in rules:
        if any(_has(text, needle) for needle in needles):
            result.update(hints)
            break
    return result


def _vendor_hints(vendor: str) -> dict[str, str]:
    """Infer a device profile from the OUI vendor string."""
    text = (vendor or "").lower()
    result: dict[str, str] = {}
    if not text:
        return result
    camera = next((name for name in CAMERA_VENDORS if contains_word(text, name)), "")
    if camera:
        result.update({"device_type": "camera", "os_name": "Camera firmware", "brand": camera})
    elif "apple" in text:
        result.update({"brand": "Apple", "os_name": "Apple device", "device_type": "phone"})
    elif "samsung" in text:
        result.update({"brand": "Samsung", "device_type": "phone"})
    elif "raspberry" in text:
        result.update({"brand": "Raspberry Pi", "model": "Raspberry Pi", "os_name": "Linux", "device_type": "computer"})
    elif "espressif" in text or "tuya" in text or "shelly" in text:
        result.update({"device_type": "smart-home", "os_name": "Embedded / RTOS"})
    elif any(x in text for x in ("sonos",)):
        result.update({"brand": "Sonos", "device_type": "speaker"})
    elif any(x in text for x in ("roku",)):
        result.update({"brand": "Roku", "model": "Roku", "device_type": "tv", "os_name": "Roku OS"})
    elif any(x in text for x in ("google", "nest")):
        result.update({"brand": "Google", "device_type": "smart-home"})
    elif "amazon" in text:
        result.update({"brand": "Amazon", "device_type": "smart-home"})
    elif "sony" in text:
        result.update({"brand": "Sony", "device_type": "tv"})
    elif any(x in text for x in ("brother", "canon", "epson", "xerox", "lexmark")):
        result.update({"brand": vendor, "device_type": "printer"})
    elif any(contains_word(text, x) for x in ("intel", "dell", "lenovo", "hp", "asustek", "asustek computer", "micro-star", "gigabyte", "realtek")):
        result.update({"device_type": "computer"})
    elif any(x in text for x in ("vmware", "virtualbox", "qemu", "xen", "parallels", "docker")):
        result.update({"device_type": "server", "os_name": "Virtual machine"})
    elif any(x in text for x in ("ubiquiti", "cisco", "netgear", "tp-link", "d-link", "mikrotik", "trendnet", "edimax", "linksys")):
        result.update({"device_type": "router", "os_name": "Router firmware"})
    elif any(x in text for x in ("xiaomi", "huawei", "oneplus", "oppo", "vivo", "motorola", "lg electronics", "htc")):
        result.update({"device_type": "phone", "os_name": "Android"})
    return result


def identify_device(
    ip: str,
    mac: str = "",
    *,
    vendor: str = "",
    hostname: str = "",
    ports: dict[int, str] | None = None,
    gateway: str = "",
    local_ip: str = "",
    local_hostname: str = "",
    model: str = "",
    kind: str = "",
) -> dict[str, str]:
    """Classify a host into brand/model/OS/type, with conservative guesses."""
    ports = ports or {}
    port_set = set(ports)
    vendor = vendor or lookup_vendor(mac)
    hints: dict[str, str] = {
        "brand": "",
        "model": "",
        "os_name": "",
        "device_type": "unknown",
    }

    def merge(new: dict[str, str]) -> None:
        for key, value in new.items():
            if value and hints.get(key) in ("", "unknown", None):
                hints[key] = value

    clean_host = (hostname or "").strip().rstrip(".")
    clean_host = re.sub(r"\.(local|lan|home|internal|localdomain)$", "", clean_host, flags=re.I)
    if clean_host.startswith("_") or clean_host.lower() in {"localhost"}:
        clean_host = ""

    if model:
        hints["model"] = model
    merge(_hostname_hints(clean_host))
    merge(_hostname_hints(model))
    if kind:
        merge({"device_type": kind})

    # Position on the network beats a guess from the network-card vendor.
    if ip and ip == local_ip:
        system = platform.system()
        merge(
            {
                "brand": platform.node() or "Local host",
                "model": local_hostname or platform.node() or "Workstation",
                "os_name": f"{system} {platform.release()}".strip(),
                "device_type": "laptop" if system == "Darwin" else "computer",
            }
        )
        # A laptop that is also the gateway is rare; local host wins.
    if ip and ip == gateway:
        merge(
            {
                "brand": hints.get("brand") or vendor or "Gateway",
                "model": hints.get("model") or "Router / Gateway",
                "os_name": hints.get("os_name") or "Router firmware",
                "device_type": "router",
            }
        )

    merge(_vendor_hints(vendor))

    # Port based hints, strongest first.
    if ip != gateway and ip != local_ip:
        if (554 in port_set or 8554 in port_set or 10554 in port_set) and hints["device_type"] in {"unknown", "iot", "smart-home", "phone", "tablet"}:
            merge({"device_type": "camera", "os_name": "Camera firmware"})
        if 9100 in port_set or 631 in port_set or 515 in port_set:
            merge({"device_type": "printer"})
        if 3389 in port_set:
            merge({"os_name": "Windows", "device_type": hints.get("device_type") if hints.get("device_type") not in {"unknown", None} else "computer"})
        if 62078 in port_set:
            merge({"brand": "Apple", "model": "iPhone / iPad", "os_name": "iOS", "device_type": "phone"})
        if (8008 in port_set or 8009 in port_set) and hints["device_type"] in {"unknown", "tv", "smart-home"}:
            merge({"brand": "Google", "device_type": "tv", "os_name": "Cast"})
        if 1883 in port_set and hints["device_type"] == "unknown":
            merge({"device_type": "smart-home", "os_name": "Embedded / RTOS"})
        if (8000 in port_set or 32400 in port_set) and hints["device_type"] == "unknown":
            merge({"device_type": "server"})
        if {135, 139, 445} & port_set and hints["device_type"] == "unknown":
            merge({"os_name": "Windows", "device_type": "computer"})
        if 22 in port_set and hints["device_type"] == "unknown":
            merge({"device_type": "server", "os_name": "Linux / Unix"})
        if 53 in port_set and hints["device_type"] == "unknown":
            merge({"device_type": "router"})

    if hints["device_type"] == "unknown" and hints["os_name"] == "Camera firmware":
        hints["device_type"] = "camera"

    device_type = hints["device_type"] or "unknown"
    brand = hints["brand"] or vendor or "Unknown"
    model = hints["model"] or (clean_host if clean_host and not clean_host.lower().startswith(("unknown", "android-")) else "")
    os_name = hints["os_name"] or "Unknown"

    if clean_host:
        display_name = clean_host
    elif ip == gateway:
        display_name = "Router"
    elif ip == local_ip:
        display_name = platform.node() or "This device"
    elif device_type == "camera":
        display_name = f"{brand} camera" if brand != "Unknown" else "Camera"
    elif brand != "Unknown":
        display_name = f"{brand} {model}".strip() if model else brand
    else:
        display_name = f"Unknown device ({ip})"

    return {
        "name": display_name,
        "brand": brand,
        "model": model or "—",
        "vendor": vendor or (brand if brand != "Unknown" else ""),
        "os_name": os_name,
        "device_type": device_type,
        "icon": DEVICE_ICONS.get(device_type, DEVICE_ICONS["unknown"]),
    }


def risk_from_ports(ports: dict[int, str] | None) -> tuple[int, str]:
    """Quick port-based risk heuristic used after discovery."""
    port_set = {int(p) for p in (ports or {})}
    score = 0
    if 23 in port_set:
        score += 32
    if 21 in port_set:
        score += 20
    if 7547 in port_set:
        score += 16
    if 3389 in port_set:
        score += 10
    if 445 in port_set:
        score += 8
    if 139 in port_set:
        score += 5
    if 554 in port_set:
        score += 5
    if 5900 in port_set:
        score += 8
    if 5555 in port_set:
        score += 12
    if 161 in port_set:
        score += 5
    score += min(len(port_set), 8)
    score = min(score, 60)
    level = "high" if score >= 40 else "medium" if score >= 18 else "low"
    return score, level


# ------------------------------------------------------------------- scanner
class Scanner:
    """Discovery and port probing engine."""

    def __init__(self, settings) -> None:
        self.settings = settings

    # ----------------------------------------------------------- capabilities
    def capabilities(self) -> dict[str, Any]:
        """Installed optional tools and built-in features."""
        return {
            "nmap": bool(shutil.which("nmap")),
            "arp-scan": bool(shutil.which("arp-scan")),
            "fping": bool(shutil.which("fping")),
            "ping": bool(shutil.which("ping")),
            "arp table": True,
            "tcp probe": True,
        }

    def effective_method(self) -> str:
        """Human-readable description of the active discovery pipeline."""
        base = "nmap + ARP + TCP probe" if shutil.which("nmap") else "ping/TCP sweep + ARP"
        return f"arp-scan + {base}" if shutil.which("arp-scan") else base

    def plan_targets(self) -> list[str]:
        """Targets that would be scanned right now (for status displays)."""
        override = str(self.settings.get("scan_target") or "").strip()
        if override:
            return [override]
        info = primary_network()
        return [info.get("cidr") or "auto-detect unavailable"]

    def resolve_target(self, network: dict | None = None) -> dict[str, Any]:
        """Resolve target CIDR + local gateway/interface info for a network."""
        override = str(self.settings.get("scan_target") or "").strip()
        if network and not network.get("is_active"):
            override = ""  # the override replaces the active network only
        info = primary_network()
        cidr = override or (network or {}).get("cidr") or info.get("cidr") or ""
        if subnet_has_no_hosts(cidr):
            cidr = info.get("cidr", "")
        gateway = (network or {}).get("gateway") or info.get("gateway") or default_gateway()[0] or ""
        iface = (network or {}).get("iface") or info.get("iface") or ""
        local_ip = info.get("ip", "")
        local_mac = info.get("mac", "")
        # If a custom target was given, still try to identify a local IP that
        # lies inside it, otherwise keep auto-detected local interface details.
        return {
            "cidr": cidr,
            "gateway": gateway,
            "iface": iface,
            "local_ip": local_ip,
            "local_mac": local_mac,
            "ssid": (network or {}).get("ssid") or info.get("ssid", ""),
        }

    # -------------------------------------------------------------- ping scan
    def _ping_once(self, ip: str) -> bool:
        if WINDOWS:
            args = ["ping", "-n", "1", "-w", "800", ip]
        elif MACOS:
            args = ["ping", "-c", "1", "-W", "1000", ip]
        else:
            args = ["ping", "-c", "1", "-W", "1", ip]
        code, out, _ = run_command(args, timeout=2.0)
        if code != 0:
            return False
        lower = out.lower()
        # Different locales, but successful replies contain TTL= or time=.
        return "ttl=" in lower or "time=" in lower or "bytes from" in lower

    def _ping_sweep(self, targets: list[str], workers: int = 64) -> set[str]:
        alive: set[str] = set()
        if not targets:
            return alive
        if not shutil.which("ping"):
            return alive
        if shutil.which("fping") and len(targets) <= 1024:
            code, out, _ = run_command(["fping", "-a", "-q", "-r", "1", "-t", "400", *targets], timeout=60)
            if code in (0, 1):  # 1 = some hosts did not answer
                return {line.strip() for line in out.splitlines()} & set(targets)
        workers = min(workers, max(4, len(targets)))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fingtu-ping") as pool:
            futures = {pool.submit(self._ping_once, ip): ip for ip in targets}
            for future in as_completed(futures):
                try:
                    if future.result():
                        alive.add(futures[future])
                except Exception:
                    continue
        return alive

    def _tcp_sweep(self, targets: list[str], timeout: float = 0.2) -> set[str]:
        """Quick connect probes that make the kernel ARP-resolve silent hosts."""
        if not targets or len(targets) > 1026:
            return set()
        ports = (80, 443, 22, 445, 62078)
        alive: set[str] = set()
        lock = threading.Lock()

        def probe(ip: str) -> bool:
            for port in ports:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                        sock.settimeout(timeout)
                        result = sock.connect_ex((ip, port))
                        if result == 0:
                            return True
                except OSError:
                    continue
            return False

        with ThreadPoolExecutor(max_workers=128, thread_name_prefix="fingtu-tcp") as pool:
            futures = {pool.submit(probe, ip): ip for ip in targets}
            for future in as_completed(futures):
                try:
                    if future.result():
                        with lock:
                            alive.add(futures[future])
                except Exception:
                    continue
        return alive

    def _arp_scan(self, cidr: str, iface: str) -> dict[str, dict]:
        """Layer-2 sweep; needs root or passwordless sudo, otherwise returns nothing."""
        if not shutil.which("arp-scan"):
            return {}
        args = [*admin_prefix(), "arp-scan", "-q"]
        if iface:
            args += ["-I", iface]
        _, out, _ = run_command([*args, cidr], timeout=60)
        hosts: dict[str, dict] = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and is_ip(parts[0]) and normalize_mac(parts[1]):
                hosts[parts[0]] = {"ip": parts[0], "mac": normalize_mac(parts[1]), "vendor": "", "hostname": ""}
        return hosts

    # ---------------------------------------------------------------- nmap xml
    def _nmap_discover(self, cidr: str) -> tuple[dict[str, dict], str] | None:
        """Run nmap host discovery. Returns (hosts, error) or None if no nmap."""
        nmap = shutil.which("nmap")
        if not nmap:
            return None
        code, out, err = run_command(
            [nmap, "-sn", "-T4", "--max-retries", "1", "-oX", "-", cidr],
            timeout=min(120, 30 + (len(parse_cidr(cidr)) // 16)),
        )
        hosts: dict[str, dict] = {}
        if out.strip():
            try:
                root = ET.fromstring(out[out.find("<nmaprun") :] if "<nmaprun" in out else out)
            except ET.ParseError:
                root = None
            if root is not None:
                for host in root.findall(".//host"):
                    status = host.find("status")
                    if status is not None and status.attrib.get("state") != "up":
                        continue
                    ip, mac, vendor, hostname = "", "", "", ""
                    for addr in host.findall("address"):
                        atype = addr.attrib.get("addrtype", "")
                        if atype == "ipv4":
                            ip = addr.attrib.get("addr", "")
                        elif atype == "mac":
                            mac = normalize_mac(addr.attrib.get("addr", ""))
                            vendor = addr.attrib.get("vendor", "")
                    h = host.find("hostnames/hostname")
                    if h is not None:
                        hostname = h.attrib.get("name", "")
                    if ip:
                        hosts[ip] = {"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname}
        if code not in (0,) and not hosts:
            return ({}, err.strip() or f"nmap exited {code}")
        return (hosts, "")

    # -------------------------------------------------------------- discovery
    def discover(
        self,
        cidr: str | None = None,
        network: dict | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Discover devices on a LAN and return recognised host records."""

        def note(message: str) -> None:
            if progress:
                try:
                    progress(message)
                except Exception:
                    pass

        net = self.resolve_target(network)
        target_cidr = (cidr or net["cidr"] or "").strip()
        if not target_cidr:
            raise RuntimeError(
                "No network target could be detected. Set an override CIDR in Settings or add a network."
            )
        if not valid_network(target_cidr):
            raise RuntimeError(f"Invalid network target: {target_cidr}")
        targets = parse_cidr(target_cidr)
        if not targets:
            raise RuntimeError(f"Network target has no usable IPv4 hosts: {target_cidr}")
        target_set = set(targets)
        gateway = net.get("gateway", "")
        local_ip = net.get("local_ip", "")
        iface = net.get("iface", "")

        hosts: dict[str, dict[str, Any]] = {}
        nmap_error = ""
        note(f"Discovering hosts on {target_cidr}…")
        nmap_result = self._nmap_discover(target_cidr)
        if nmap_result is not None:
            nmap_hosts, nmap_error = nmap_result
            hosts.update({ip: dict(row) for ip, row in nmap_hosts.items()})
        if local_ip in target_set:
            for ip, row in self._arp_scan(target_cidr, iface).items():
                if ip in target_set:
                    hosts.setdefault(ip, row)
                    hosts[ip]["mac"] = hosts[ip].get("mac") or row["mac"]
        if not hosts:
            note("Pinging addresses…")
            alive = self._ping_sweep(targets)
            note("Probing common ports…")
            tcp_alive = self._tcp_sweep(targets)
            for ip in alive | tcp_alive:
                hosts.setdefault(ip, {"ip": ip, "mac": "", "vendor": "", "hostname": ""})
            if not hosts:
                # Last chance: the ARP cache may already know local devices.
                for ip, mac in parse_arp_table().items():
                    if ip in target_set:
                        hosts[ip] = {"ip": ip, "mac": mac, "vendor": "", "hostname": ""}

        # Supplement MAC addresses: ping hosts without MAC to populate ARP,
        # then merge the OS neighbour cache (also picks up silent ARP entries).
        ping_missing = [ip for ip, row in hosts.items() if not row.get("mac")]
        if ping_missing:
            self._ping_sweep(ping_missing, workers=32)
        arp = parse_arp_table()
        for ip, mac in arp.items():
            if ip in target_set:
                if ip not in hosts:
                    hosts[ip] = {"ip": ip, "mac": mac, "vendor": "", "hostname": ""}
                elif not hosts[ip].get("mac"):
                    hosts[ip]["mac"] = mac

        # Make sure gateway and this machine are represented when in range.
        if gateway and gateway in target_set and gateway not in hosts:
            hosts[gateway] = {"ip": gateway, "mac": arp.get(gateway, ""), "vendor": "", "hostname": ""}
        if local_ip and local_ip in target_set:
            hosts.setdefault(local_ip, {"ip": local_ip, "mac": net.get("local_mac", ""), "vendor": "", "hostname": ""})
            if not hosts[local_ip].get("mac"):
                hosts[local_ip]["mac"] = arp.get(local_ip, "") or net.get("local_mac", "")

        # Fill vendor + hostname data.
        local_hostname = socket.gethostname()
        if self.settings.get_bool("resolve_hostnames", True):
            if local_ip in target_set:
                note("Asking devices for their names (mDNS/SSDP)…")
                for ip, info in discover_names(sorted(hosts), local_ip).items():
                    if ip in hosts:
                        row = hosts[ip]
                        row["hostname"] = info.get("name") or row.get("hostname", "")
                        row["vendor"] = row.get("vendor") or info.get("vendor", "")
                        row["model"] = info.get("model", "")
                        row["kind"] = info.get("kind", "")
            note("Resolving hostnames…")
            pending = [row for row in hosts.values() if not row.get("hostname")]
            if pending:
                with ThreadPoolExecutor(max_workers=min(16, len(pending)), thread_name_prefix="fingtu-dns") as pool:
                    futures = {pool.submit(_reverse_dns, row["ip"]): row for row in pending}
                    for future in as_completed(futures):
                        row = futures[future]
                        try:
                            name = future.result()
                        except Exception:
                            name = ""
                        if name:
                            row["hostname"] = name
        for row in hosts.values():
            ip = row["ip"]
            if not row.get("mac"):
                if ip == local_ip and net.get("local_mac"):
                    row["mac"] = net["local_mac"]
                elif ip in arp:
                    row["mac"] = arp[ip]
            if not row.get("mac"):
                row["mac"] = f"ip:{ip}"
            norm_mac = normalize_mac(row["mac"])
            if norm_mac:
                row["mac"] = norm_mac
            if ip == local_ip:
                row["hostname"] = local_hostname
            elif ip == gateway and (not row.get("hostname") or row["hostname"].lower() == "_gateway"):
                row["hostname"] = "router"
            if not row.get("vendor"):
                row["vendor"] = lookup_vendor(row.get("mac", ""))

        # Probe discovery ports on live hosts.
        ports_by_host: dict[str, dict[int, str]] = {ip: {} for ip in hosts}
        if self.settings.get_bool("probe_ports", True) and hosts:
            note(f"Probing common ports on {len(hosts)} host(s)…")
            tasks = [(ip, port) for ip in hosts for port in DISCOVERY_PORTS]
            open_found: dict[str, dict[int, str]] = {ip: {} for ip in hosts}
            lock = threading.Lock()

            def probe(task: tuple[str, int]) -> None:
                ip, port = task
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                        sock.settimeout(0.28)
                        if sock.connect_ex((ip, port)) == 0:
                            with lock:
                                open_found[ip][port] = SERVICE_PORTS.get(port, "open")
                except OSError:
                    return

            with ThreadPoolExecutor(max_workers=min(128, max(8, len(tasks))), thread_name_prefix="fingtu-ports") as pool:
                for future in as_completed([pool.submit(probe, task) for task in tasks]):
                    try:
                        future.result()
                    except Exception:
                        continue
            ports_by_host = open_found

        # Build final host records.
        records: list[dict[str, Any]] = []
        for ip, row in hosts.items():
            ports = ports_by_host.get(ip, {})
            ident = identify_device(
                ip,
                row.get("mac", ""),
                vendor=row.get("vendor", ""),
                hostname=row.get("hostname", ""),
                ports=ports,
                gateway=gateway,
                local_ip=local_ip,
                local_hostname=local_hostname,
                model=row.get("model", ""),
                kind=row.get("kind", ""),
            )
            risk_score, risk_level = risk_from_ports(ports)
            records.append(
                {
                    "ip": ip,
                    "mac": row.get("mac", f"ip:{ip}"),
                    "hostname": row.get("hostname", ""),
                    "vendor": ident["vendor"],
                    "brand": ident["brand"],
                    "model": ident["model"],
                    "os_name": ident["os_name"],
                    "device_type": ident["device_type"],
                    "icon": ident["icon"],
                    "name": ident["name"],
                    "ports": {str(k): v for k, v in sorted(ports.items())},
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "is_gateway": ip == gateway,
                    "is_local": ip == local_ip,
                }
            )
        records.sort(key=lambda item: _ip_sort_key(item["ip"]))
        return records


# ---------------------------------------------------------------- helpers
def _ip_sort_key(ip: str) -> tuple[int, int]:
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except (ValueError, ipaddress.AddressValueError):
        return (1, 0)


def _reverse_dns(ip: str) -> str:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return (name or "").strip()
    except (OSError, socket.error):
        return ""


def valid_network(cidr: str) -> bool:
    try:
        network = ipaddress.ip_network(str(cidr).strip(), strict=False)
        return network.version == 4
    except ValueError:
        return False


def subnet_has_no_hosts(cidr: str | None) -> bool:
    return not bool(parse_cidr(cidr))


def scan_ports(
    ip: str,
    ports: list[int] | None = None,
    timeout: float = 0.35,
    workers: int = 128,
) -> dict[int, str]:
    """TCP connect scan for a host. Returns ``{port: service}`` for open ports."""
    if not ports:
        ports = PUBLIC_PORTS
    open_ports: dict[int, str] = {}
    lock = threading.Lock()

    def probe(port: int) -> None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((ip, port)) == 0:
                    with lock:
                        open_ports[port] = SERVICE_PORTS.get(port, "open")
        except OSError:
            return

    with ThreadPoolExecutor(max_workers=min(workers, max(8, len(ports))), thread_name_prefix="fingtu-portscan") as pool:
        for future in as_completed([pool.submit(probe, port) for port in ports]):
            try:
                future.result()
            except Exception:
                continue
    return dict(sorted(open_ports.items()))


def all_ports_advanced() -> list[int]:
    """Ports covered by an advanced Python scan."""
    return list(EXTRA_HIGH_PORTS)
