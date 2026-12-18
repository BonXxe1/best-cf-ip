#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""聚合公开优选 IP / 域名及订阅节点，去重后按国家输出。

优化重点：
- 普通 HTTP(S) 来源直接抓取；URL 查询参数中的合法 ?port= 仅作为默认端口。
- sub:// 来源按 HTTPS 订阅地址抓取，支持明文列表及常见 Base64 订阅。
- 支持 IP、域名、socks/http、VLESS、VMess、Trojan、SS、Hysteria 等常见节点 URI。
- 仅收录公网 IP / 合法域名，端口仍受 ALLOWED_PORTS 白名单约束。
- 多线程抓取、确定性去重、失败重试、原子写入和空结果保护。

仅使用 Python 标准库，建议 Python 3.9+。
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import base64
import binascii
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, unquote_plus, urlsplit, urlunsplit

# ============================================================
# 配置
# ============================================================

# 普通源。?port= 是本地默认端口，请求前会去掉。
SOURCES: Dict[str, str] = {
    "cfyes": "https://bestcf.pages.dev/cfyes/ipv6.txt",
    "IPDB": "https://raw.githubusercontent.com/ymyuuu/IPDB/refs/heads/main/BestCF/bestcfv6.txt",
    "vvhan": "https://bestcf.pages.dev/vvhan/ipv6.txt",
    "joname1": "https://raw.githubusercontent.com/joname1/BestCFip/refs/heads/main/ipv6.txt",
    "nirevil": "https://bestcf.pages.dev/nirevil/ipv6.txt",
    "bestcf_cmliu": "https://bestcf.pages.dev/cmliu/all.txt",
    "bestcf_vps789_top100": "https://bestcf.pages.dev/vps789/top100.txt",
    #域名
    "域名": "https://bestcf.pages.dev/domain/all.txt",
    #订阅
    "天诚 5": "https://api.soso.sryze.cc/AutoSubFBot.txt",
    "天诚 1": "https://bestcf.pages.dev/tiancheng/all.txt",
    "天诚 2": "https://bestcf.pages.dev/tiancheng2/all.txt",
    "CM": "sub://sub.cmliussss.net",
    "Mia": "sub://sub.mia.xx.kg",
    "Moist_R": "sub://owo.o00o.ooo",
    "洛璃": "sub://loli.sub.us.ci",
    "老王": "sub://sub.eooce.xx.kg",
    "文烨": "sub://sub.keaeye.icu",
    "Kristi": "sub://sub.mot.cloudns.biz",
    "周润发": "sub://zrf.zrf.me",
    "DanFeng": "sub://sub.danfeng.eu.org",
    #WARP
    "核心段": "https://warp-masque-bestip.pages.dev/?ips=50&level=p0&port=random",
    "核心段IPV6": "https://bestcf.pages.dev/WARP/WARP-IPv6.txt",
    
}

# 模板, 国家码, 路径里用小写还是大写
GROUPED_SOURCES = [
    (
        "proxifly",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/countries/{cc}/data.txt",
        ["HK", "TW", "US", "SG", "JP", "KR", "NL", "DE"],
        True,
    ),
    (
        "gslege",
        "https://raw.githubusercontent.com/gslege/CloudflareIP/refs/heads/main/{cc}.txt",
        ["US", "JP", "SG", "DE", "NL"],
        True,
    ),
    (
        "tiancheng",
        "https://bestcf.pages.dev/tiancheng/{cc}.txt",
        ["HK", "SG", "JP", "KR", "US", "TW"],
        False,
    ),
    (
        "tiancheng2",
        "https://bestcf.pages.dev/tiancheng2/{cc}.txt",
        ["HK", "DE", "JP", "KR", "SG", "US", "TW"],
        False,
    ),
    (
        "tiancheng3",
        "https://bestcf.pages.dev/tiancheng3/{cc}.txt",
        ["HK", "SG", "JP", "KR", "US", "TW"],
        False,
    ),
    (
        "s5gy",
        "https://bestcf.pages.dev/s5gy/{cc}.txt",
        ["HK", "SG", "JP", "KR", "US", "TW"],
        False,
    ),
    (
        "bestcf_gslege",
        "https://bestcf.pages.dev/gslege/{cc}.txt",
        ["SG", "DE", "US", "NL", "JP"],
        True,
    ),
    (
        "kafemars",
        "https://raw.githubusercontent.com/KafeMars/best-ips-domains/main/CF-BestIPs-{cc}",
        ["HK", "JP", "SG", "US"],
        True,
    ),
]

ALLOWED_PORTS = {
    "443", "8443", "2053", "2083", "2087", "2096",
    "80", "8080", "3128", "1080", "8888", "8880",
    "2052", "2082", "2086", "2095", "10808", "10809",
    "7443", "4443",
}
ORDER = ["HK", "SG", "JP", "KR", "TW", "US", "DE", "NL", "AE", "GB", "CF"]
OUTPUT_FILE = "best_ips_grouped_full.txt"
DEFAULT_PORT = "443"
WORKERS = 10
FETCH_TIMEOUT = 15
MAX_BYTES = 2_000_000

# ============================================================
# 国家 / 机场码
# ============================================================

CC_SET = set(
    """
    AD AE AF AG AI AL AM AO AR AT AU AZ BA BB BD BE BF BG BH BI BJ BN BO BR BS BT BW BY BZ
    CA CD CG CH CI CL CN CO CR CV CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FM
    FR GA GB GD GE GH GM GN GQ GR GT GW GY HN HR HT HU ID IE IL IN IQ IR IS IT JM JO JP KE
    KG KH KI KM KN KP KR KW KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MG MH MK ML MM
    MN MR MT MU MV MW MX MY MZ NA NE NG NI NL NO NP NR NZ OM PA PE PG PH PK PL PS PT PW PY
    QA RO RS RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SY SZ TD TG TH TJ TL TM TN
    TO TR TT TZ UA UG US UY UZ VA VC VE VN VU WS YE ZA ZM ZW HK MO TW
    """.split()
)

# CT/CU/CM 在这些列表里是运营商，不是国家。CU/CM 不放进 CC_SET。
ISP_PREFIX = (
    ("CMCC", "移动"),
    ("CUCC", "联通"),
    ("CTCC", "电信"),
    ("CM", "移动"),
    ("CU", "联通"),
    ("CT", "电信"),
)

COLO = {
    "HKG": "HK", "MFM": "MO", "SIN": "SG",
    "NRT": "JP", "HND": "JP", "KIX": "JP", "FUK": "JP", "OKA": "JP",
    "ICN": "KR", "GMP": "KR", "TPE": "TW", "KHH": "TW",
    "LAX": "US", "SJC": "US", "SFO": "US", "SEA": "US", "DFW": "US", "ORD": "US",
    "IAD": "US", "EWR": "US", "ATL": "US", "MIA": "US", "DEN": "US", "PHX": "US",
    "BOS": "US", "SLC": "US", "LAS": "US", "MCI": "US", "MSP": "US", "DTW": "US",
    "CLT": "US", "IAH": "US", "PDX": "US", "SAN": "US", "AUS": "US", "BNA": "US",
    "RDU": "US", "PHL": "US", "CLE": "US", "PIT": "US",
    "FRA": "DE", "MUC": "DE", "BER": "DE", "DUS": "DE", "HAM": "DE", "STR": "DE", "TXL": "DE",
    "AMS": "NL", "LHR": "GB", "MAN": "GB", "LCY": "GB", "EDI": "GB",
    "CDG": "FR", "MRS": "FR", "ORY": "FR",
    "DXB": "AE", "AUH": "AE", "SYD": "AU", "MEL": "AU", "BNE": "AU", "PER": "AU",
    "BOM": "IN", "DEL": "IN", "MAA": "IN", "BLR": "IN", "HYD": "IN",
    "GRU": "BR", "GIG": "BR", "YYZ": "CA", "YVR": "CA", "YUL": "CA",
    "ARN": "SE", "MXP": "IT", "FCO": "IT", "MAD": "ES", "BCN": "ES",
    "WAW": "PL", "VIE": "AT", "ZRH": "CH", "GVA": "CH", "CPH": "DK", "HEL": "FI", "OSL": "NO",
    "IST": "TR", "LIS": "PT", "PRG": "CZ", "BUD": "HU", "ATH": "GR", "TLV": "IL",
    "BKK": "TH", "KUL": "MY", "CGK": "ID", "MNL": "PH", "SGN": "VN", "HAN": "VN",
    "JNB": "ZA", "CPT": "ZA", "EZE": "AR", "SCL": "CL", "BOG": "CO", "MEX": "MX", "LIM": "PE",
    "AKL": "NZ", "DME": "RU", "LED": "RU", "IEV": "UA", "KBP": "UA",
    "DOH": "QA", "BAH": "BH", "KWI": "KW", "RUH": "SA", "JED": "SA", "CAI": "EG",
    "DUB": "IE", "BRU": "BE", "LUX": "LU", "OTP": "RO", "SOF": "BG", "BEG": "RS",
}

EN_NAMES = sorted(
    [
        ("united states", "US"), ("united kingdom", "GB"), ("hong kong", "HK"),
        ("hongkong", "HK"), ("singapore", "SG"), ("netherlands", "NL"),
        ("germany", "DE"), ("australia", "AU"), ("canada", "CA"), ("japan", "JP"),
        ("korea", "KR"), ("taiwan", "TW"), ("france", "FR"), ("india", "IN"),
        ("brazil", "BR"), ("turkey", "TR"), ("vietnam", "VN"), ("malaysia", "MY"),
        ("indonesia", "ID"), ("philippines", "PH"), ("thailand", "TH"),
        ("russia", "RU"), ("italy", "IT"), ("spain", "ES"), ("switzerland", "CH"),
        ("sweden", "SE"), ("poland", "PL"), ("macau", "MO"), ("macao", "MO"),
        ("america", "US"), ("britain", "GB"),
    ],
    key=lambda item: -len(item[0]),
)

CN_NAMES = sorted(
    [
        ("香港", "HK"), ("台湾", "TW"), ("台灣", "TW"), ("日本", "JP"),
        ("新加坡", "SG"), ("韩国", "KR"), ("韓國", "KR"), ("美国", "US"), ("美國", "US"),
        ("德国", "DE"), ("德國", "DE"), ("荷兰", "NL"), ("荷蘭", "NL"),
        ("英国", "GB"), ("英國", "GB"), ("法国", "FR"), ("法國", "FR"),
        ("澳大利亚", "AU"), ("澳洲", "AU"), ("加拿大", "CA"),
        ("阿联酋", "AE"), ("阿聯酋", "AE"), ("俄罗斯", "RU"), ("俄羅斯", "RU"),
        ("巴西", "BR"), ("土耳其", "TR"), ("泰国", "TH"), ("泰國", "TH"),
        ("越南", "VN"), ("马来西亚", "MY"), ("馬來西亞", "MY"),
        ("印度尼西亚", "ID"), ("印尼", "ID"), ("菲律宾", "PH"), ("菲律賓", "PH"),
        ("澳门", "MO"), ("澳門", "MO"), ("意大利", "IT"), ("西班牙", "ES"),
        ("瑞士", "CH"), ("瑞典", "SE"), ("印度", "IN"),
    ],
    key=lambda item: -len(item[0]),
)


# 城市 / 地区映射。只有备注中明确出现这些位置标识时才输出地区；
# 不会把来源名称（例如 tiancheng3、proxifly）当作地区。
AIRPORT_REGIONS = {
    "HKG": "香港", "MFM": "澳门", "SIN": "新加坡",
    "NRT": "东京", "HND": "东京", "KIX": "大阪", "FUK": "福冈", "OKA": "冲绳",
    "ICN": "首尔", "GMP": "首尔", "TPE": "台北", "KHH": "高雄",
    "LAX": "洛杉矶", "SJC": "圣何塞", "SFO": "旧金山", "SEA": "西雅图",
    "DFW": "达拉斯", "ORD": "芝加哥", "IAD": "华盛顿", "EWR": "纽瓦克",
    "ATL": "亚特兰大", "MIA": "迈阿密", "DEN": "丹佛", "PHX": "凤凰城",
    "BOS": "波士顿", "SLC": "盐湖城", "LAS": "拉斯维加斯", "MCI": "堪萨斯城",
    "MSP": "明尼阿波利斯", "DTW": "底特律", "CLT": "夏洛特", "IAH": "休斯敦",
    "PDX": "波特兰", "SAN": "圣迭戈", "AUS": "奥斯汀", "BNA": "纳什维尔",
    "RDU": "罗利", "PHL": "费城", "CLE": "克利夫兰", "PIT": "匹兹堡",
    "FRA": "法兰克福", "MUC": "慕尼黑", "BER": "柏林", "DUS": "杜塞尔多夫",
    "HAM": "汉堡", "STR": "斯图加特", "TXL": "柏林", "AMS": "阿姆斯特丹",
    "LHR": "伦敦", "MAN": "曼彻斯特", "LCY": "伦敦", "EDI": "爱丁堡",
    "CDG": "巴黎", "MRS": "马赛", "ORY": "巴黎", "DXB": "迪拜", "AUH": "阿布扎比",
    "SYD": "悉尼", "MEL": "墨尔本", "BNE": "布里斯班", "PER": "珀斯",
    "BOM": "孟买", "DEL": "新德里", "MAA": "金奈", "BLR": "班加罗尔", "HYD": "海得拉巴",
    "GRU": "圣保罗", "GIG": "里约热内卢", "YYZ": "多伦多", "YVR": "温哥华", "YUL": "蒙特利尔",
    "ARN": "斯德哥尔摩", "MXP": "米兰", "FCO": "罗马", "MAD": "马德里", "BCN": "巴塞罗那",
    "WAW": "华沙", "VIE": "维也纳", "ZRH": "苏黎世", "GVA": "日内瓦", "CPH": "哥本哈根",
    "HEL": "赫尔辛基", "OSL": "奥斯陆", "IST": "伊斯坦布尔", "LIS": "里斯本",
    "PRG": "布拉格", "BUD": "布达佩斯", "ATH": "雅典", "TLV": "特拉维夫",
    "BKK": "曼谷", "KUL": "吉隆坡", "CGK": "雅加达", "MNL": "马尼拉",
    "SGN": "胡志明市", "HAN": "河内", "JNB": "约翰内斯堡", "CPT": "开普敦",
    "EZE": "布宜诺斯艾利斯", "SCL": "圣地亚哥", "BOG": "波哥大", "MEX": "墨西哥城",
    "LIM": "利马", "AKL": "奥克兰", "DME": "莫斯科", "LED": "圣彼得堡",
    "DOH": "多哈", "BAH": "麦纳麦", "KWI": "科威特城", "RUH": "利雅得",
    "JED": "吉达", "CAI": "开罗", "DUB": "都柏林", "BRU": "布鲁塞尔",
    "LUX": "卢森堡", "OTP": "布加勒斯特", "SOF": "索菲亚", "BEG": "贝尔格莱德",
}

EN_REGION_NAMES = sorted([
    ("washington dc", "华盛顿"), ("washington", "华盛顿"), ("los angeles", "洛杉矶"),
    ("san jose", "圣何塞"), ("san francisco", "旧金山"), ("new york", "纽约"),
    ("seattle", "西雅图"), ("chicago", "芝加哥"), ("newark", "纽瓦克"),
    ("atlanta", "亚特兰大"), ("miami", "迈阿密"), ("dallas", "达拉斯"),
    ("phoenix", "凤凰城"), ("denver", "丹佛"), ("boston", "波士顿"),
    ("salt lake city", "盐湖城"), ("las vegas", "拉斯维加斯"),
    ("minneapolis", "明尼阿波利斯"), ("detroit", "底特律"), ("charlotte", "夏洛特"),
    ("houston", "休斯敦"), ("portland", "波特兰"), ("san diego", "圣迭戈"),
    ("austin", "奥斯汀"), ("nashville", "纳什维尔"), ("raleigh", "罗利"),
    ("philadelphia", "费城"), ("cleveland", "克利夫兰"), ("pittsburgh", "匹兹堡"),
    ("tokyo", "东京"), ("osaka", "大阪"), ("fukuoka", "福冈"), ("okinawa", "冲绳"),
    ("seoul", "首尔"), ("taipei", "台北"), ("kaohsiung", "高雄"),
    ("frankfurt", "法兰克福"), ("munich", "慕尼黑"), ("berlin", "柏林"),
    ("dusseldorf", "杜塞尔多夫"), ("hamburg", "汉堡"), ("stuttgart", "斯图加特"),
    ("amsterdam", "阿姆斯特丹"), ("london", "伦敦"), ("manchester", "曼彻斯特"),
    ("edinburgh", "爱丁堡"), ("paris", "巴黎"), ("marseille", "马赛"),
    ("dubai", "迪拜"), ("abu dhabi", "阿布扎比"), ("sydney", "悉尼"),
    ("melbourne", "墨尔本"), ("brisbane", "布里斯班"), ("perth", "珀斯"),
], key=lambda item: -len(item[0]))

CN_REGION_NAMES = sorted([
    "华盛顿", "洛杉矶", "圣何塞", "旧金山", "西雅图", "达拉斯", "芝加哥", "纽约",
    "纽瓦克", "亚特兰大", "迈阿密", "丹佛", "凤凰城", "波士顿", "盐湖城", "拉斯维加斯",
    "堪萨斯城", "明尼阿波利斯", "底特律", "夏洛特", "休斯敦", "波特兰", "圣迭戈", "奥斯汀",
    "纳什维尔", "罗利", "费城", "克利夫兰", "匹兹堡", "东京", "大阪", "福冈", "冲绳",
    "首尔", "台北", "高雄", "法兰克福", "慕尼黑", "柏林", "杜塞尔多夫", "汉堡", "斯图加特",
    "阿姆斯特丹", "伦敦", "曼彻斯特", "爱丁堡", "巴黎", "马赛", "迪拜", "阿布扎比",
    "悉尼", "墨尔本", "布里斯班", "珀斯", "孟买", "新德里", "金奈", "班加罗尔", "海得拉巴",
    "圣保罗", "里约热内卢", "多伦多", "温哥华", "蒙特利尔", "斯德哥尔摩", "米兰", "罗马",
    "马德里", "巴塞罗那", "华沙", "维也纳", "苏黎世", "日内瓦", "哥本哈根", "赫尔辛基", "奥斯陆",
    "伊斯坦布尔", "里斯本", "布拉格", "布达佩斯", "雅典", "特拉维夫", "曼谷", "吉隆坡", "雅加达",
    "马尼拉", "胡志明市", "河内", "约翰内斯堡", "开普敦", "布宜诺斯艾利斯", "圣地亚哥", "波哥大",
    "墨西哥城", "利马", "奥克兰", "莫斯科", "圣彼得堡", "多哈", "利雅得", "都柏林", "布鲁塞尔",
    "卢森堡", "布加勒斯特", "索菲亚", "贝尔格莱德",
], key=len, reverse=True)


def extract_region(remark: str) -> str:
    """只从节点备注提取可识别的真实城市/地区，不使用来源名称或运营商名称。"""
    if not remark:
        return ""
    text = unquote(remark).strip()
    if not text:
        return ""

    # 中文城市名可直接识别，例如 US-华盛顿、美国|华盛顿。
    for name in CN_REGION_NAMES:
        if name in text:
            return name

    lowered = text.lower()
    for name, region in EN_REGION_NAMES:
        if re.search(r"(?<![a-z])" + re.escape(name) + r"(?![a-z])", lowered):
            return region

    # 常见三字母机场/城市代码，例如 US-IAD、JP-NRT。
    for code, region in AIRPORT_REGIONS.items():
        if re.search(r"(?<![A-Za-z0-9])" + re.escape(code) + r"(?![A-Za-z0-9])", text, re.I):
            return region

    # 明确的管道分隔字段允许直接提供地区名；过滤来源名、编号、测速和运营商字段。
    ignored = re.compile(
        r"^(?:[A-Z]{2,3}|(?:CMCC|CUCC|CTCC|CM|CU|CT)|移动|联通|电信|"
        r"节点|优选|高速|直连|中转|落地|备用|主用|tiancheng\d*|proxifly|"
        r"gslege|s5gy|kafemars|bestcf(?:_.*)?|\d+)$",
        re.I,
    )
    parts = [part.strip().strip("[](){}【】") for part in re.split(r"[|｜]", text)]
    for part in parts[1:]:
        candidate = re.sub(r"^(?:地区|城市|location|region)\s*[:：=]\s*", "", part, flags=re.I).strip()
        candidate = re.sub(r"\s+", " ", candidate)
        if candidate and len(candidate) <= 20 and not ignored.fullmatch(candidate):
            # 只接受显式字段中的中文地区名，或普通英文地名（避免把测速/节点备注误当地区）。
            if re.search(r"[一-鿿]", candidate):
                return candidate
            if re.fullmatch(r"[A-Za-z][A-Za-z .'-]{1,24}", candidate) and candidate.lower() not in {
                "node", "default", "proxy", "fast", "best", "test", "unknown"
            }:
                for name, region in EN_REGION_NAMES:
                    if candidate.lower() == name:
                        return region
    return ""

TOKEN_RE = re.compile(
    r"(?:(?:socks5|socks4|https?)://)?"
    r"(?:"
    r"\[[0-9A-Fa-f:]+\]"
    r"|(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f:]*"
    r"|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}"
    r")"
    r"(?::\d{1,5})?"
    r"(?:#[^\s]+)?",
    re.I,
)
SCHEME_RE = re.compile(r"^(?:socks5|socks4|https?)://", re.I)
DOMAIN_RE = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}"
)

# ============================================================
# 解析与抓取
# ============================================================

PROXY_URI_SCHEMES = {
    "socks5", "socks4", "http", "https", "vless", "vmess",
    "trojan", "ss", "hysteria", "hysteria2", "tuic",
}
PROXY_URI_RE = re.compile(r"^(?:" + "|".join(sorted(PROXY_URI_SCHEMES)) + r")://", re.I)
SCHEME_RE = re.compile(r"^(?:socks5|socks4|https?)://", re.I)
DOMAIN_RE = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}"
)
TOKEN_RE = re.compile(
    r"(?:(?:socks5|socks4|https?)://)?"
    r"(?:\[[0-9A-Fa-f:]+\]|(?:\d{1,3}\.){3}\d{1,3}|"
    r"(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f:]*|"
    r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63})"
    r"(?::\d{1,5})?(?:#[^\s]+)?",
    re.I,
)


@dataclass(frozen=True)
class Job:
    name: str
    url: str = ""
    inline: str = ""
    default_cc: str = ""
    default_port: str = ""
    is_subscription: bool = False
    priority: int = 0


@dataclass(frozen=True)
class Entry:
    host: str
    port: str
    cc: str
    region: str = ""
    is_isp: bool = False
    cc_confidence: int = 0  # 2=备注明确标注，1=来源国家分组，0=未知/CF
    source_priority: int = 0


@dataclass(frozen=True)
class JobResult:
    name: str
    count: int
    error: str = ""


def log(message: str) -> None:
    print(message, flush=True)


def split_url_port(url: str) -> Tuple[str, str]:
    """移除 URL 上合法的 port 参数，同时尽量保留原始 query 编码。"""
    parts = urlsplit(url)
    default_port = ""
    kept: List[str] = []
    for segment in parts.query.split("&") if parts.query else []:
        key, sep, value = segment.partition("=")
        decoded_key = unquote_plus(key)
        decoded_value = unquote_plus(value) if sep else ""
        if decoded_key == "port" and decoded_value in ALLOWED_PORTS:
            default_port = decoded_value
        else:
            kept.append(segment)
    clean_query = "&".join(kept)
    clean_url = urlunsplit((parts.scheme, parts.netloc, parts.path, clean_query, ""))
    return clean_url, default_port


def normalize_subscription_url(raw: str) -> str:
    """sub:// 是配置中的订阅标记，实际通过 HTTPS 请求对应主机。"""
    if raw.lower().startswith("sub://"):
        return "https://" + raw[6:].lstrip("/")
    return raw


def fetch(url: str) -> str:
    """带有限重试和大小保护的 HTTP 抓取。超限时失败，不静默截断。"""
    last_error: Optional[BaseException] = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (compatible; BestIPCollector/2.0)",
                    "Accept": "text/plain, text/*, application/json, */*;q=0.8",
                    "Cache-Control": "no-cache",
                },
            )
            with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
                content_type = response.headers.get("Content-Type", "").lower()
                raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError(f"响应超过大小限制 {MAX_BYTES:,} bytes")
            text = raw.decode("utf-8-sig", errors="replace")
            head = text[:512].lstrip().lower()
            if "text/html" in content_type or "<!doctype html" in head or "<html" in head:
                return ""
            return text
        except urllib.error.HTTPError as exc:
            last_error = exc
            # 典型客户端错误无需重复请求；限流和服务端错误允许重试。
            if 400 <= exc.code < 500 and exc.code != 429:
                break
        except ValueError as exc:  # 响应超限等确定性错误无需重试
            last_error = exc
            break
        except Exception as exc:  # 网络错误、超时、响应异常
            last_error = exc
        if attempt < 2:
            time.sleep(0.5 * (2 ** attempt))
    raise RuntimeError(str(last_error) if last_error else "fetch failed")


def _decode_b64(value: str) -> Optional[bytes]:
    value = re.sub(r"\s+", "", value).strip()
    if not value or not re.fullmatch(r"[A-Za-z0-9_+/=-]+", value):
        return None
    value += "=" * ((4 - len(value) % 4) % 4)
    try:
        return base64.b64decode(value, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None


def decode_subscription_payload(text: str) -> str:
    """识别常见 Base64 订阅；普通明文列表保持原样。"""
    stripped = text.strip().lstrip("\ufeff")
    if not stripped:
        return ""
    # 明文订阅/节点列表已经可解析，不做 Base64 猜测。
    if PROXY_URI_RE.search(stripped) or re.search(
        r"(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]|(?:[\w-]+\.)+[a-z]{2,63}[:#]",
        stripped,
        re.I,
    ):
        return stripped
    # 订阅常见为单行或多行 Base64；仅在解码后像文本且含节点标识时采用。
    compact = re.sub(r"\s+", "", stripped)
    if len(compact) < 24:
        return stripped
    decoded = _decode_b64(compact)
    if not decoded:
        return stripped
    try:
        candidate = decoded.decode("utf-8-sig")
    except UnicodeDecodeError:
        return stripped
    if not candidate:
        return stripped
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in candidate) / len(candidate)
    has_markers = bool(
        PROXY_URI_RE.search(candidate)
        or re.search(r"(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]|(?:[\w-]+\.)+[a-z]{2,63}[:#]", candidate, re.I)
        or re.search(r"(?:server|server_port|address|add|port)\s*[:=]", candidate, re.I)
    )
    return candidate if printable >= 0.90 and has_markers else stripped


def is_public_ip(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return False


def valid_domain(host: str) -> bool:
    if not host or len(host) > 253 or ".." in host:
        return False
    if host.startswith(".") or host.endswith("."):
        return False
    lowered = host.lower()
    if "updated" in lowered or lowered.startswith(("ipv4.", "ipv6.")):
        return False
    if not DOMAIN_RE.fullmatch(host):
        return False
    return all(1 <= len(label) <= 63 and not label.startswith("-") and not label.endswith("-")
               for label in host.split("."))


def canonical_host(host: str) -> Optional[str]:
    host = host.strip().strip("[]")
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.lower() if valid_domain(host) else None
    if not ip.is_global:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        return ip.compressed.lower()
    return str(ip)


def format_host(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.lower()
    if isinstance(ip, ipaddress.IPv6Address):
        return f"[{ip.compressed.lower()}]"
    return str(ip)


def extract_meta(remark: str, default_cc: str) -> Tuple[str, str, bool, int]:
    """返回国家码、运营商标签、是否运营商标签、国家判断置信等级。"""
    remark = remark.strip()
    isp = ""
    cc = ""
    if remark:
        token = re.split(r"[\s|/]+", remark, maxsplit=1)[0]
        upper = token.upper()
        for prefix, name in ISP_PREFIX:
            if upper == prefix or upper.startswith(prefix + "-") or upper.startswith(prefix + "_"):
                isp = name
                break

        if not isp:
            match = re.match(r"^([A-Za-z]{2})(?:$|[^A-Za-z])", token)
            if match:
                candidate = match.group(1).upper()
                candidate = "GB" if candidate == "UK" else candidate
                if candidate in CC_SET:
                    cc = candidate

        if not cc and not isp:
            match = re.match(r"^([A-Za-z]{3})", token)
            if match and match.group(1).upper() in COLO:
                cc = COLO[match.group(1).upper()]

        if not cc and not isp:
            lowered = remark.lower()
            for name, code in EN_NAMES:
                if lowered.startswith(name):
                    cc = code
                    break

        if not cc:
            for name, code in CN_NAMES:
                if name in remark:
                    cc = code
                    break

        if not cc and not isp:
            for match in re.finditer(r"(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])", remark):
                candidate = "GB" if match.group(1) == "UK" else match.group(1)
                if candidate in CC_SET:
                    cc = candidate
                    break

        if not cc and not isp:
            for match in re.finditer(r"(?<![A-Za-z])([A-Z]{3})(?![A-Za-z0-9])", remark):
                if match.group(1) in COLO:
                    cc = COLO[match.group(1)]
                    break

        if not isp:
            for word, name in (("电信", "电信"), ("联通", "联通"), ("移动", "移动")):
                if word in remark:
                    isp = name
                    break

    if cc:
        return cc, isp, bool(isp), 2
    fallback = (default_cc or "CF").upper()
    if fallback == "UK":
        fallback = "GB"
    return fallback, isp, bool(isp), 1 if default_cc else 0


def _parse_proxy_uri(line: str, default_port: str) -> Optional[Tuple[str, str, str]]:
    """解析常见代理 URI，返回 host、port、remark；无法识别时返回 None。"""
    if not PROXY_URI_RE.match(line):
        return None
    scheme = line.split(":", 1)[0].lower()
    remark = unquote(urlsplit(line).fragment or "").strip()

    if scheme == "vmess":
        payload = line[len("vmess://"):].split("#", 1)[0]
        decoded = _decode_b64(payload)
        if not decoded:
            return None
        try:
            data = json.loads(decoded.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        host = str(data.get("add") or data.get("address") or data.get("server") or "")
        port = str(data.get("port") or default_port)
        remark = remark or str(data.get("ps") or data.get("name") or "")
        return host, port, remark

    if scheme == "ss":
        parsed = urlsplit(line)
        # SIP002: method:password@host:port；旧格式常把整段 authority 做 Base64。
        if "@" not in parsed.netloc:
            decoded = _decode_b64(parsed.netloc.split(":", 1)[0])
            if decoded:
                try:
                    decoded_text = decoded.decode("utf-8")
                    authority = decoded_text.rsplit("@", 1)[-1]
                    parsed_authority = urlsplit("ss://" + authority)
                    if parsed_authority.hostname:
                        host = parsed_authority.hostname
                        port = str(parsed_authority.port or default_port)
                        return host, port, remark
                except (UnicodeDecodeError, ValueError):
                    pass
        try:
            if parsed.hostname:
                return parsed.hostname, str(parsed.port or default_port), remark
        except ValueError:
            return None
        return None

    try:
        parsed = urlsplit(line)
        if not parsed.hostname:
            return None
        return parsed.hostname, str(parsed.port or default_port), remark
    except ValueError:
        return None


def split_endpoint(line: str) -> Tuple[str, str, str]:
    body = SCHEME_RE.sub("", line.strip(), count=1)
    remark = ""
    if "#" in body:
        body, remark = body.split("#", 1)
    body = body.strip()
    remark = remark.strip()

    if body.startswith("["):
        if "]" not in body:
            return "", "", remark
        host, rest = body[1:].split("]", 1)
        if rest and not rest.startswith(":"):
            return "", "", remark
        port = rest[1:] if rest.startswith(":") else ""
        return host, port, remark

    # 完整 IPv6 地址必须先按地址解析，避免把末段误识别为端口。
    try:
        ipaddress.IPv6Address(body)
        return body, "", remark
    except ValueError:
        pass

    if body.count(":") >= 2:
        return body, "", remark
    if ":" in body:
        host, port = body.rsplit(":", 1)
        if port.isdigit():
            return host, port, remark
        return "", "", remark
    return body, "", remark


def parse_record(
    line: str,
    default_port: str = DEFAULT_PORT,
    default_cc: str = "",
    source_region: str = "",
    source_priority: int = 0,
) -> Optional[Entry]:
    line = line.strip().lstrip("\ufeff")
    if not line or line.startswith(("#", "//", "<", "!")):
        return None

    uri_data = _parse_proxy_uri(line, default_port or DEFAULT_PORT)
    if uri_data:
        host_raw, port_raw, remark = uri_data
    else:
        host_raw, port_raw, remark = split_endpoint(line)

    host = canonical_host(host_raw)
    if not host:
        return None

    if port_raw:
        if not port_raw.isdigit():
            return None
        try:
            port = str(int(port_raw))
        except ValueError:
            return None
        if port not in ALLOWED_PORTS:
            return None
    else:
        port = default_port or DEFAULT_PORT
        if port not in ALLOWED_PORTS:
            return None

    cc, isp, is_isp, confidence = extract_meta(remark, default_cc)
    # 地区只从节点自身备注提取；source_region 旧参数不再参与输出，
    # 因为它代表来源名（如 tiancheng3），不是地理位置。
    region = extract_region(remark)
    return Entry(
        host=host,
        port=port,
        cc=cc,
        region=region,
        is_isp=is_isp,
        cc_confidence=confidence,
        source_priority=source_priority,
    )


def _scalar(value: str) -> str:
    value = value.strip().rstrip(",")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value


def _structured_records(text: str) -> List[str]:
    """抽取常见 Clash/Mihomo YAML、Sing-box/JSON 中的 server + port。"""
    records: List[str] = []
    stripped = text.strip()

    # JSON: 递归查找 server/address/add 与 port/server_port。
    if stripped.startswith(("{", "[")):
        try:
            root = json.loads(stripped)
        except json.JSONDecodeError:
            root = None

        def walk(value: object) -> None:
            if isinstance(value, dict):
                host = next((value.get(key) for key in ("server", "address", "add", "hostname") if value.get(key)), None)
                port = next((value.get(key) for key in ("server_port", "port") if value.get(key) is not None), None)
                name = next((value.get(key) for key in ("name", "tag", "ps", "remarks") if value.get(key)), "")
                if isinstance(host, str) and port is not None and str(port).isdigit():
                    rendered_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
                    records.append(f"{rendered_host}:{port}" + (f"#{name}" if name else ""))
                for child in value.values():
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)

        if root is not None:
            walk(root)
            if records:
                return records

    # Clash/Mihomo YAML: 仅读取 proxies: 下的条目，不把 proxy-groups 当节点。
    in_proxies = False
    current: Dict[str, str] = {}

    def flush_yaml_item() -> None:
        host = current.get("server") or current.get("address")
        port = current.get("port") or current.get("server-port")
        name = current.get("name") or current.get("tag") or ""
        if host and port and port.isdigit():
            rendered_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
            records.append(f"{rendered_host}:{port}" + (f"#{name}" if name else ""))

    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if re.match(r"^\s*proxies\s*:", line):
            in_proxies = True
            current = {}
            continue
        if in_proxies and re.match(r"^[^\s#][^:]*\s*:", line):
            flush_yaml_item()
            current = {}
            in_proxies = False
            continue
        if not in_proxies:
            continue
        match = re.match(r"^\s*-\s*([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if match:
            flush_yaml_item()
            current = {match.group(1).lower(): _scalar(match.group(2))}
            continue
        match = re.match(r"^\s+([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if match:
            current[match.group(1).lower()] = _scalar(match.group(2))
    flush_yaml_item()
    return records


def iter_records(text: str) -> Iterable[str]:
    structured = _structured_records(text)
    if structured:
        yield from structured
        return

    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith(("#", "//", "<", "!")):
            continue
        # 一条代理 URI 的备注可包含空格，必须整体保留。
        if PROXY_URI_RE.match(line):
            yield line
            continue

        # 常见 CSV: IP, ..., Port, ..., CountryCode
        if "," in line and not line.lower().startswith("ip,"):
            parts = [part.strip() for part in line.split(",")]
            if (
                len(parts) >= 5
                and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", parts[0])
                and parts[2].isdigit()
            ):
                country = parts[4].upper()
                yield f"{parts[0]}:{parts[2]}" + (
                    f"#{country}" if re.fullmatch(r"[A-Z]{2}", country) else ""
                )
                continue

        # 含管道符的来源行常把备注写在同一行，交给 parse_record 处理。
        if " | " in line:
            yield line
            continue

        found = list(TOKEN_RE.finditer(line))
        if len(found) >= 2:
            for match in found:
                yield match.group(0)
        else:
            yield line


class Collector:
    def __init__(self) -> None:
        self.best: Dict[Tuple[str, str], Entry] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _rank(item: Entry) -> Tuple[int, int, int, int, str, str]:
        # 备注明确国家 > 国家分组默认值 > 未知；同等级时优先保留明确地区。
        # 来源优先级用于解决冲突，使并发抓取结果保持确定性。
        return (
            item.cc_confidence,
            int(item.cc != "CF"),
            int(bool(item.region)),
            int(item.is_isp),
            -item.source_priority,
            item.region,
        )

    def add(self, item: Entry) -> None:
        key = (item.host.lower(), item.port)
        with self._lock:
            old = self.best.get(key)
            if old is None or self._rank(item) > self._rank(old):
                self.best[key] = item

    def lines_by_cc(self) -> Dict[str, List[str]]:
        grouped: Dict[str, List[str]] = defaultdict(list)
        for item in self.best.values():
            # 输出格式固定为：IP:端口#国家代码；不输出城市、地区或来源名称。
            line = f"{format_host(item.host)}:{item.port}#{item.cc}"
            grouped[item.cc].append(line)
        for rows in grouped.values():
            rows.sort(key=_line_sort_key)
        return grouped


def _line_sort_key(line: str) -> tuple:
    body = line.split("#", 1)[0]
    if body.startswith("["):
        host, port = body[1:].split("]:", 1)
    else:
        host, port = body.rsplit(":", 1)
    try:
        ip = ipaddress.ip_address(host)
        return (0 if ip.version == 4 else 1, ip.packed, int(port))
    except ValueError:
        return (2, host.lower().encode("utf-8"), int(port))


def feed_text(
    text: str,
    collector: Collector,
    default_cc: str = "",
    source_region: str = "",
    default_port: str = "",
    source_priority: int = 0,
) -> int:
    count = 0
    for record in iter_records(text):
        parsed = parse_record(
            record,
            default_port=default_port or DEFAULT_PORT,
            default_cc=default_cc,
            source_region=source_region,
            source_priority=source_priority,
        )
        if parsed is not None:
            collector.add(parsed)
            count += 1
    return count


def build_jobs() -> List[Job]:
    jobs: List[Job] = []
    seen_urls = set()
    priority = 0

    for name, raw in SOURCES.items():
        raw = raw.strip()
        if raw.lower().startswith(("http://", "https://", "sub://")):
            normalized = normalize_subscription_url(raw)
            url, port = split_url_port(normalized)
            if url not in seen_urls:
                seen_urls.add(url)
                jobs.append(Job(
                    name=name,
                    url=url,
                    default_port=port,
                    is_subscription=raw.lower().startswith("sub://"),
                    priority=priority,
                ))
        else:
            # 非 URL 项按用户原始约定，直接作为 IP / 域名记录。
            jobs.append(Job(name=name, inline=raw, default_port=DEFAULT_PORT, priority=priority))
        priority += 1

    for name, template, countries, upper in GROUPED_SOURCES:
        for country in countries:
            path_cc = country.upper() if upper else country.lower()
            url, port = split_url_port(template.format(cc=path_cc))
            if url in seen_urls:
                continue
            seen_urls.add(url)
            jobs.append(Job(
                name=f"{name}/{country.upper()}",
                url=url,
                default_cc=country.upper(),
                default_port=port,
                priority=priority,
            ))
            priority += 1
    return jobs


def run_job(job: Job, collector: Collector) -> JobResult:
    try:
        payload = job.inline if not job.url else fetch(job.url)
        if not payload:
            return JobResult(job.name, 0, "空响应或 HTML 页面")
        if job.is_subscription:
            payload = decode_subscription_payload(payload)
        count = feed_text(
            payload,
            collector,
            default_cc=job.default_cc,
            default_port=job.default_port,
            source_priority=job.priority,
        )
        if count == 0:
            return JobResult(job.name, 0, "未解析到有效 IP / 域名 / 节点")
        return JobResult(job.name, count)
    except Exception as exc:  # 单个来源失败不得拖垮整个任务
        return JobResult(job.name, 0, f"{type(exc).__name__}: {exc}")


def write_output(collector: Collector, output_file: str = OUTPUT_FILE) -> List[str]:
    grouped = collector.lines_by_cc()
    lines: List[str] = []
    for country in ORDER:
        lines.extend(grouped.pop(country, []))
    for country in sorted(grouped):
        lines.extend(grouped[country])

    # 空结果不覆盖上次成功结果，避免源站故障导致输出被清空。
    if not lines:
        log("[保护] 本轮没有有效记录，保留已有输出文件。")
        return []

    target = Path(output_file)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", delete=False,
            dir=str(target.parent), prefix=target.name + ".", suffix=".tmp",
        ) as handle:
            temp_path = handle.name
            handle.write("\n".join(lines) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
    return lines


# ============================================================
# 自检
# ============================================================

def self_check() -> None:
    cases = [
        ("43.164.132.109:443#KR [优选高速 64.85ms 15.7Mbps]", "43.164.132.109", "443", "KR", ""),
        ("108.162.198.8#jp 【日本】 JP", "108.162.198.8", "443", "JP", ""),
        ("[2606:4700::1]:443#IPDBv6-abc", "2606:4700::1", "443", "CF", ""),
        ("162.159.236.194:443#NRT-联通", "162.159.236.194", "443", "JP", "联通"),
        ("198.41.208.74#CM-Default", "198.41.208.74", "443", "CF", "移动"),
        ("104.18.40.100:2096#Canada", "104.18.40.100", "2096", "CA", ""),
        ("socks5://165.154.20.187:10808", "165.154.20.187", "10808", "CF", ""),
        ("shopify.com:443#优选 | shopify.com", "shopify.com", "443", "CF", ""),
        ("Cm.Soso.Edu.Kg", "cm.soso.edu.kg", "443", "CF", ""),
        ("104.18.33.50#US 美国节点 | 01", "104.18.33.50", "443", "US", ""),
        ("172.64.158.198#HKG", "172.64.158.198", "443", "HK", ""),
        ("104.17.22.231#CF 移动优选", "104.17.22.231", "443", "CF", "移动"),
        ("104.18.85.29#CMCC", "104.18.85.29", "443", "CF", "移动"),
        ("vless://uuid@example.com:8443#US-LAX", "example.com", "8443", "US", ""),
        ("trojan://password@example.com:443#JP-Tokyo", "example.com", "443", "JP", ""),
        ("socks5://user:pass@example.com:10808#HK-SOCKS", "example.com", "10808", "HK", ""),
    ]
    for raw, host, port, cc, _legacy_tag in cases:
        got = parse_record(raw)
        assert got is not None, raw
        assert (got.host, got.port, got.cc) == (host, port, cc), (raw, got)

    assert parse_record("104.17.164.774") is None
    assert parse_record("127.0.0.1:443") is None
    assert parse_record("ipv4.list.updated.at#Upd20261020_11:51") is None
    assert parse_record("[2606:4700::1]junk:443") is None
    assert parse_record("example.com:1234") is None  # 不在端口白名单

    multi = list(iter_records("8.222.219.140#SG 47.57.245.232#HK"))
    assert len(multi) == 2, multi
    kept = list(iter_records("43.175.131.30:443#天诚优选1 | 港岛茶记 | HK | 43.175.131.30:443"))
    assert len(kept) == 1 and parse_record(kept[0]).cc == "HK"

    url, port = split_url_port("https://example.com/a.txt?port=8443&x=a%2Fb")
    assert url == "https://example.com/a.txt?x=a%2Fb" and port == "8443"
    url, port = split_url_port("https://example.com/?port=random")
    assert url.endswith("?port=random") and port == ""

    # 明确国家标签应胜过分组默认国家，且结果不依赖插入先后。
    first = parse_record("1.1.1.1#JP", default_cc="US")
    second = parse_record("1.1.1.1", default_cc="US")
    assert first and second and first.cc_confidence > second.cc_confidence
    collector_a, collector_b = Collector(), Collector()
    collector_a.add(first); collector_a.add(second)
    collector_b.add(second); collector_b.add(first)
    assert collector_a.best[("1.1.1.1", "443")].cc == "JP"
    assert collector_b.best[("1.1.1.1", "443")].cc == "JP"

    # Base64 订阅解码及 VMess / SS URI。
    encoded = base64.b64encode(b"vless://uuid@example.com:443#US-Test").decode()
    decoded = decode_subscription_payload(encoded)
    assert decoded.startswith("vless://")
    vmess_payload = base64.b64encode(json.dumps({"add": "example.com", "port": 443, "ps": "US-VMess"}).encode()).decode()
    vmess_entry = parse_record("vmess://" + vmess_payload)
    assert vmess_entry and vmess_entry.host == "example.com" and vmess_entry.cc == "US"
    ss_payload = base64.b64encode(b"aes-128-gcm:password@example.com:443").decode()
    ss_entry = parse_record("ss://" + ss_payload + "#JP-SS")
    assert ss_entry and ss_entry.host == "example.com" and ss_entry.cc == "JP"

    clash_yaml = """proxies:
  - name: HK-01
    type: vless
    server: example.com
    port: 443
  - name: JP-01
    type: trojan
    server: 2.2.2.2
    port: 8443
proxy-groups:
  - name: AUTO
"""
    yaml_rows = list(iter_records(clash_yaml))
    assert len(yaml_rows) == 2, yaml_rows
    assert parse_record(yaml_rows[0]).host == "example.com"
    json_rows = list(iter_records('{"outbounds":[{"type":"vless","tag":"US-1","server":"example.com","server_port":443}]}'))
    assert len(json_rows) == 1 and parse_record(json_rows[0]).cc == "US", json_rows

    encoded_yaml = base64.b64encode(clash_yaml.encode()).decode()
    assert "proxies:" in decode_subscription_payload(encoded_yaml)
    sub_jobs = [job for job in build_jobs() if job.is_subscription]
    assert len(sub_jobs) == sum(1 for value in SOURCES.values() if value.lower().startswith("sub://"))

    # 输出只保留国家代码；不输出地区、城市、来源名或运营商名。
    output_check = Collector()
    no_region = parse_record(
        "2.27.109.62:443", default_cc="HK", source_region="tiancheng3"
    )
    assert no_region is not None
    output_check.add(no_region)
    assert output_check.lines_by_cc()["HK"] == ["2.27.109.62:443#HK"]

    washington = parse_record("2.27.109.62:443#US-IAD")
    assert washington and washington.cc == "US" and washington.region == "华盛顿"
    explicit_washington = parse_record("2.27.109.62:443#US|华盛顿")
    assert explicit_washington and explicit_washington.region == "华盛顿"
    tokyo = parse_record("2.27.109.62:443#JP-Tokyo")
    assert tokyo and tokyo.cc == "JP" and tokyo.region == "东京"
    no_fake_region = parse_record("2.27.109.62:443#US 美国节点 | 01")
    assert no_fake_region and no_fake_region.region == ""
    output_check = Collector()
    output_check.add(washington)
    assert output_check.lines_by_cc()["US"] == ["2.27.109.62:443#US"]
    output_check = Collector()
    output_check.add(tokyo)
    assert output_check.lines_by_cc()["JP"] == ["2.27.109.62:443#JP"]


# ============================================================
# 主程序
# ============================================================

def main(argv: Optional[List[str]] = None) -> int:
    global FETCH_TIMEOUT
    parser = argparse.ArgumentParser(description="聚合公开优选 IP / 域名")
    parser.add_argument("--workers", type=int, default=WORKERS, help="并发抓取数")
    parser.add_argument("--timeout", type=int, default=FETCH_TIMEOUT, help="单次请求超时秒数")
    parser.add_argument("--output", default=OUTPUT_FILE, help="输出文件路径")
    args = parser.parse_args(argv)

    FETCH_TIMEOUT = max(3, args.timeout)
    workers = max(1, args.workers)

    self_check()
    started = time.monotonic()
    collector = Collector()
    jobs = build_jobs()
    workers = min(workers, max(1, len(jobs)))
    stats: Dict[str, JobResult] = {}

    log(f"[开始] {len(jobs)} 个来源，并发 {workers}")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(run_job, job, collector): job.name for job in jobs}
        for future in as_completed(future_map):
            name = future_map[future]
            try:
                result = future.result()
            except Exception as exc:  # 最后一层保护
                result = JobResult(name, 0, f"未处理异常: {type(exc).__name__}: {exc}")
            stats[name] = result
            if result.error:
                log(f"[失败] {name}: {result.error}")
            else:
                log(f"[完成] {name}: {result.count} 条")

    lines = write_output(collector, args.output)
    parsed_total = sum(result.count for result in stats.values())
    failed = sorted(name for name, result in stats.items() if result.error)
    log("---- 汇总 ----")
    for name, result in sorted(stats.items()):
        if result.count:
            log(f"  {name}: {result.count}")
    log(f"解析命中: {parsed_total}")
    log(f"去重后: {len(lines)} -> {args.output}")
    log(f"失败来源: {len(failed)}" + (f" ({', '.join(failed)})" if failed else ""))
    log(f"用时: {time.monotonic() - started:.1f}s")
    return 0 if lines else 1


if __name__ == "__main__":
    raise SystemExit(main())
