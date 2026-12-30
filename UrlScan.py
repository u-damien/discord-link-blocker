"""
Filename    : UrlScan.py
Project     : Discord Link Blocker
Description : Link scanning with VirusTotal

Public API : 4 requests per minute, 500 per day (https://docs.virustotal.com/reference/url-info)
"""

# pylint: disable=invalid-name
import asyncio
import base64
import enum
import os
import time
from dataclasses import dataclass

import aiohttp

API_URL = "https://www.virustotal.com/api/v3/urls/"
TIMEOUT = aiohttp.ClientTimeout(total=10)
CACHE_SECONDS = 3600
UNKNOWN_CACHE_SECONDS = 300
QUOTA_PAUSE_SECONDS = 60

# {HTTP code: (explanation, cache duration)}
HTTP_ERRORS = {
    401: ("VT_TOKEN refused by VirusTotal", 0),
    404: ("Unknown link from VirusTotal", UNKNOWN_CACHE_SECONDS),
    429: ("VirusTotal quota reached", 0),
}


class Verdict(enum.Enum):
    # Result of a search. UNKNOWN: the link could not be verified
    MALICIOUS = "malveillant"
    CLEAN = "sain"
    UNKNOWN = "non vérifié"


@dataclass(frozen=True)
class ScanResult:
    # Verdict and clear explanation
    verdict: Verdict
    detail: str


_cache = {}  # {url: (expiration, ScanResult)}
_quota = {"blocked_until": 0.0}


async def scan_url(url: str, threshold: int = 1) -> ScanResult:
    """
    Search a link in VirusTotal. Never raises a network exception
    :param url: link to verify, original case
    :param threshold: number of engines from which the link is malicious
    """
    now = time.monotonic()
    for expired in [key for key, (expiration, _) in _cache.items() if expiration <= now]:
        del _cache[expired]
    if url in _cache:
        return _cache[url][1]
    if now < _quota["blocked_until"]:
        return ScanResult(Verdict.UNKNOWN, "VirusTotal quota reached")

    result, cache_seconds = await _request(url, threshold)
    if cache_seconds:
        _cache[url] = (now + cache_seconds, result)
    return result


async def _request(url: str, threshold: int) -> tuple:
    # Query the API. Returns (ScanResult, cache duration in seconds)
    token = os.getenv("VT_TOKEN")
    if not token:
        return ScanResult(Verdict.UNKNOWN, "VT_TOKEN is missing from the .env file"), 0

    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    headers = {"accept": "application/json", "x-apikey": token}
    try:
        async with aiohttp.ClientSession(timeout=TIMEOUT) as session:
            async with session.get(API_URL + url_id, headers=headers) as response:
                if response.status == 429:
                    _quota["blocked_until"] = time.monotonic() + QUOTA_PAUSE_SECONDS
                if response.status in HTTP_ERRORS:
                    detail, cache_seconds = HTTP_ERRORS[response.status]
                    return ScanResult(Verdict.UNKNOWN, detail), cache_seconds
                response.raise_for_status()
                data = await response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats["malicious"]
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, KeyError, TypeError) as error:
        return ScanResult(Verdict.UNKNOWN, f"VirusTotal error ({type(error).__name__})"), 0

    if sum(stats.values()) == 0:
        return ScanResult(Verdict.UNKNOWN, "not yet analyzed by VirusTotal"), 0
    detail = f"{malicious} engine(s) VirusTotal on {sum(stats.values())}"
    verdict = Verdict.MALICIOUS if malicious >= threshold else Verdict.CLEAN
    return ScanResult(verdict, detail), CACHE_SECONDS