#!/usr/bin/env python3
"""
F5 BIG-IP QKView Generator and iHealth Uploader

Connects to one or more F5 BIG-IP devices via REST API, generates a qkview
diagnostic file on each device, downloads it locally, then uploads it to
F5 iHealth for analysis — all concurrently.

Usage:
    Single device (IP address or hostname):
        python bulkqkview.py -t 192.168.1.1 -u admin -p secret \
            --ihealth-client-id <client_id> --ihealth-client-secret <client_secret>

        python bulkqkview.py -t bigip-prod.example.com -u admin -p secret \
            --ihealth-client-id <client_id> --ihealth-client-secret <client_secret>

    Multiple devices from file (mix of IPs and hostnames, one per line):
        python bulkqkview.py -f devices.txt -u admin -p secret \
            --ihealth-client-id <client_id> --ihealth-client-secret <client_secret>

    Interactive credential prompting:
        Omit -p, --ihealth-client-id, and/or --ihealth-client-secret and you
        will be prompted for them securely (input is not echoed to the terminal).

        python bulkqkview.py -t 192.168.1.1 -u admin

    Collect qkviews only (skip iHealth upload):
        Use --collect-only to generate and download qkviews from one or more
        BIG-IP devices without uploading anything to iHealth.  iHealth
        credentials are not required in this mode.  Combine with --directory
        to control where the downloaded qkview files are saved.

        python bulkqkview.py --collect-only -t 192.168.1.1 -u admin -p secret \
            --directory /path/to/qkviews

        python bulkqkview.py --collect-only -f devices.txt -u admin \
            --directory /path/to/qkviews

    Upload existing qkview files (skip generation and download):
        Use --upload-only to upload all *.tar.qkview files already present in
        the output directory (--directory / -o, default '.') without
        connecting to any BIG-IP.  BIG-IP credentials and target/file
        arguments are not required.

        python bulkqkview.py --upload-only \
            --ihealth-client-id <client_id> --ihealth-client-secret <client_secret>

        python bulkqkview.py --upload-only --directory /path/to/qkviews \
            --ihealth-client-id <client_id> --ihealth-client-secret <client_secret>

    Two-phase workflow (collect now, upload later — e.g. from different
    machines, or to review qkviews before sending them to F5):
        python bulkqkview.py --collect-only -f devices.txt -u admin \
            --directory /shared/qkviews

        python bulkqkview.py --upload-only --directory /shared/qkviews \
            --ihealth-client-id <client_id> --ihealth-client-secret <client_secret>

    Move qkviews aside once uploaded to iHealth:
        Use --move-when-complete to move each qkview file into a subdirectory
        (created under --directory) after it has been successfully uploaded
        to iHealth, so the upload directory only ever contains files that
        still need uploading.  --completed-directory names that subdirectory
        and is required whenever --move-when-complete is set (it has no
        default, since it's only meaningful when uploads are happening —
        i.e. normal mode or --upload-only, not --collect-only).

        python bulkqkview.py -t 192.168.1.1 -u admin \
            --ihealth-client-id <id> --ihealth-client-secret <secret> \
            --move-when-complete --completed-directory uploaded

        python bulkqkview.py --upload-only --directory /shared/qkviews \
            --ihealth-client-id <id> --ihealth-client-secret <secret> \
            --move-when-complete --completed-directory uploaded

    Wait for low CPU before generating a qkview:
        Use --max-cpu PCT to only generate a qkview once the device's
        5-minute average CPU utilization is below PCT%.  Polls
        /mgmt/tm/sys/cpu every 30s, waiting up to 30 minutes for CPU to drop
        before giving up on that device (other devices are unaffected).
        Not valid with --upload-only (no device is queried in that mode).

        python bulkqkview.py -t 192.168.1.1 -u admin \
            --ihealth-client-id <id> --ihealth-client-secret <secret> \
            --max-cpu 30

    Proxy for iHealth (BIG-IP connections are always direct):
        python bulkqkview.py -t 192.168.1.1 -u admin \
            --ihealth-client-id <id> --ihealth-client-secret <secret> \
            --proxy-host proxy.corp.com --proxy-port 8080

        With proxy authentication:
        python bulkqkview.py -t 192.168.1.1 -u admin \
            --ihealth-client-id <id> --ihealth-client-secret <secret> \
            --proxy-host proxy.corp.com:8080 \
            --proxy-user proxyuser --proxy-pass proxypass

    NOTE on iHealth credentials:
        --ihealth-client-id and --ihealth-client-secret must be OAuth2 API
        credentials generated from the F5 iHealth portal — NOT your iHealth
        username and password.  See: https://my.f5.com/manage/s/article/K000130498
"""

import argparse
import asyncio
import aiohttp
import base64
import getpass
import json
import re
import shutil
import ssl
import sys
import logging
import time
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# F5 migrated iHealth auth to Okta-based identity (Bug ID 1225789).
# Old:  https://ihealth.f5.com  /  https://ihealth-api.f5.com
# New:  identity.account.f5.com / https://ihealth2-api.f5.com
IHEALTH_TOKEN_URL  = "https://identity.account.f5.com/oauth2/ausp95ykc80HOU7SQ357/v1/token"
IHEALTH_BASE_URL   = "https://ihealth2-api.f5.com"
IHEALTH_UPLOAD_URL = f"{IHEALTH_BASE_URL}/qkview-analyzer/api/qkviews"
IHEALTH_ACCEPT_HDR = "application/vnd.f5.ihealth.api"

# BIG-IP file-transfer API limits each GET to ~1 MiB
BIGIP_CHUNK_SIZE = 1024 * 1024  # 1 MiB

# How long (seconds) to wait for qkview generation before giving up
QKVIEW_TIMEOUT = 3600  # 1 hour

# --max-cpu: how often to re-check 5-minute average CPU, and how long to
# keep waiting for it to drop below threshold before giving up on a device.
CPU_POLL_INTERVAL = 30    # seconds between CPU checks
CPU_POLL_MAX_WAIT = 1800  # give up after 30 minutes of high CPU

# Default output directory
DEFAULT_OUTPUT_DIR = "."


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)


def tag(host: str, msg: str) -> str:
    """Prefix a log message with the device host."""
    return f"[{host}]  {msg}"


# ---------------------------------------------------------------------------
# SSL context (BIG-IP uses self-signed certs by default)
# ---------------------------------------------------------------------------

def bigip_ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# ---------------------------------------------------------------------------
# BIG-IP helpers
# ---------------------------------------------------------------------------


def _safe_filename_part(name: str) -> str:
    """Convert a hostname or IP address to a filesystem-safe string.

    Replaces dots, colons (IPv6), and any other non-alphanumeric characters
    (except hyphens, which are valid in hostnames and safe in filenames)
    with underscores.
    """
    return re.sub(r"[^a-zA-Z0-9\-]", "_", name)


def _looks_like_ip(target: str) -> bool:
    """Return True if *target* appears to be an IPv4 or IPv6 address."""
    # IPv4
    ipv4 = re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", target)
    # IPv6 — presence of a colon is sufficient heuristic
    ipv6 = ":" in target
    return bool(ipv4 or ipv6)


async def verify_connection(session: aiohttp.ClientSession, host: str,
                             auth: aiohttp.BasicAuth,
                             ssl_ctx: ssl.SSLContext) -> dict:
    """Open a connection to the BIG-IP management API and confirm authentication.

    GETs /mgmt/shared/identified-devices/config/device-info, a lightweight
    endpoint available on all BIG-IP versions that returns platform details.
    Returns the parsed JSON body so callers can log device metadata.
    Raises on connection failure or non-2xx response.
    """
    url = f"https://{host}/mgmt/shared/identified-devices/config/device-info"
    log.info(tag(host, f"Connecting to BIG-IP management API: https://{host}"))
    async with session.get(
        url,
        auth=auth,
        ssl=ssl_ctx,
        timeout=aiohttp.ClientTimeout(total=30),
    ) as resp:
        log.info(tag(host, f"Connection established  (HTTP {resp.status} {resp.reason})"))
        resp.raise_for_status()
        log.info(tag(host, "Authentication successful"))
        return await resp.json()


async def get_device_hostname(session: aiohttp.ClientSession, host: str,
                               auth: aiohttp.BasicAuth,
                               ssl_ctx: ssl.SSLContext) -> str:
    """Query the BIG-IP global settings for its configured hostname.

    Falls back to *host* (the address used to connect) if the API call fails
    or returns an empty value.
    """
    url = f"https://{host}/mgmt/tm/sys/global-settings"
    log.info(tag(host, f"Querying device hostname  →  GET {url}"))
    try:
        async with session.get(
            url,
            auth=auth,
            ssl=ssl_ctx,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as resp:
            log.info(tag(host, f"Hostname query response  (HTTP {resp.status} {resp.reason})"))
            resp.raise_for_status()
            body = await resp.json()
            hostname = body.get("hostname", "").strip()
            if hostname:
                log.info(tag(host, f"Device hostname resolved: {hostname}"))
                return hostname
    except Exception as exc:
        log.warning(tag(host, f"Could not resolve device hostname ({exc}); using '{host}' in filename"))
    return host


def _iter_leaf_stat_entries(node: dict):
    """Recursively yield each leaf "entries" dict in a BIG-IP nested-stats response.

    BIG-IP TMOS stats endpoints (e.g. /mgmt/tm/sys/cpu) return arbitrarily
    deep trees shaped like ``{"entries": {key: {"nestedStats": {...}} | {"value": ...}}}``.
    This walks that tree and yields each leaf ``entries`` dict — one whose
    values are plain ``{"value": ...}``/``{"description": ...}`` leaves
    rather than further ``nestedStats`` — so callers can scan for whatever
    field names they're interested in without hard-coding the exact nesting
    depth (which varies by platform: single-CPU vs. multi-core VIPRION
    blades, etc.).
    """
    entries = node.get("entries") if isinstance(node, dict) else None
    if not isinstance(entries, dict):
        return
    if all(isinstance(v, dict) and "nestedStats" not in v for v in entries.values()):
        yield entries
        return
    for v in entries.values():
        if isinstance(v, dict) and "nestedStats" in v:
            yield from _iter_leaf_stat_entries(v["nestedStats"])


async def get_five_min_avg_cpu(session: aiohttp.ClientSession, host: str,
                                auth: aiohttp.BasicAuth,
                                ssl_ctx: ssl.SSLContext) -> float:
    """Query the BIG-IP for its overall 5-minute average CPU utilization (%).

    GETs /mgmt/tm/sys/cpu, which reports per-core stats (one "cpuInfo" entry
    per logical CPU).  Each core exposes a ``fiveMinAvgRatio`` field — the
    percentage of the last 5 minutes that core was *not* idle — which is
    averaged across all cores to produce a single system-wide figure, the
    same one ``tmsh show sys cpu`` reports as the "5m avg" system row.  Falls
    back to ``100 - fiveMinAvgIdle`` for platforms that don't expose
    ``fiveMinAvgRatio`` directly.

    Raises RuntimeError if the response can't be parsed for CPU figures.
    """
    url = f"https://{host}/mgmt/tm/sys/cpu"
    async with session.get(
        url, auth=auth, ssl=ssl_ctx,
        timeout=aiohttp.ClientTimeout(total=30),
    ) as resp:
        resp.raise_for_status()
        body = await resp.json()

    ratios = []
    for entries in _iter_leaf_stat_entries(body):
        if "fiveMinAvgRatio" in entries:
            ratios.append(float(entries["fiveMinAvgRatio"]["value"]))
        elif "fiveMinAvgIdle" in entries:
            ratios.append(100.0 - float(entries["fiveMinAvgIdle"]["value"]))

    if not ratios:
        raise RuntimeError(
            f"Could not parse 5-minute average CPU utilization from {url} response"
        )

    return sum(ratios) / len(ratios)


async def wait_for_cpu_below_threshold(session: aiohttp.ClientSession, host: str,
                                        auth: aiohttp.BasicAuth,
                                        ssl_ctx: ssl.SSLContext,
                                        threshold: float) -> float:
    """Poll the device's 5-minute average CPU until it drops below *threshold*.

    Checks immediately, then every :data:`CPU_POLL_INTERVAL` seconds, for up
    to :data:`CPU_POLL_MAX_WAIT` seconds total.  Returns the passing CPU
    reading.  Raises RuntimeError if CPU is still at/above *threshold* once
    the wait budget is exhausted (the caller treats this the same as any
    other per-device failure — other devices are unaffected).
    """
    started = time.monotonic()
    attempt = 0
    while True:
        attempt += 1
        cpu = await get_five_min_avg_cpu(session, host, auth, ssl_ctx)
        elapsed = int(time.monotonic() - started)

        if cpu < threshold:
            log.info(tag(host, f"5-minute avg CPU: {cpu:.1f}%  (below {threshold:.1f}% threshold — proceeding)"))
            return cpu

        log.warning(tag(
            host,
            f"5-minute avg CPU: {cpu:.1f}%  (>= {threshold:.1f}% threshold, "
            f"check #{attempt}, {elapsed}s elapsed)"
        ))

        if elapsed >= CPU_POLL_MAX_WAIT:
            raise RuntimeError(
                f"CPU remained at/above {threshold:.1f}% threshold "
                f"(last reading: {cpu:.1f}%) after waiting {elapsed}s; giving up"
            )

        log.info(tag(host, f"Waiting {CPU_POLL_INTERVAL}s before re-checking CPU..."))
        await asyncio.sleep(CPU_POLL_INTERVAL)


POLL_INTERVAL = 30   # seconds between completion checks
POLL_MAX_WAIT  = QKVIEW_TIMEOUT  # give up after this many seconds

# Terminal status values returned by /mgmt/cm/autodeploy/qkview
_AUTODEPLOY_DONE   = {"FINISHED", "COMPLETED", "COMPLETE", "SUCCESS", "SUCCEEDED"}
_AUTODEPLOY_FAILED = {"FAILED", "ERROR", "CANCELLED", "CANCELED"}


async def _qkview_via_autodeploy(session: aiohttp.ClientSession, host: str,
                                  auth: aiohttp.BasicAuth, ssl_ctx: ssl.SSLContext,
                                  filename: str) -> tuple[str, str]:
    """Generate a qkview using the /mgmt/cm/autodeploy/qkview async task API.

    POSTs a task with the desired filename, then polls until the device reports
    completion.  Returns (filename, download_url) where download_url is built
    from the qkviewUri field in the completed task with localhost replaced by
    the real device address.

    Raises FileNotFoundError if the endpoint does not exist on this BIG-IP
    version so the caller can try a fallback method.
    """
    url = f"https://{host}/mgmt/cm/autodeploy/qkview"
    payload = {"name": filename}

    log.info(tag(host, f"Creating qkview task  →  POST {url}"))

    async with session.post(
        url, auth=auth, ssl=ssl_ctx, json=payload,
        timeout=aiohttp.ClientTimeout(total=30),
    ) as resp:
        body_text = await resp.text()
        if resp.status == 404:
            raise FileNotFoundError("autodeploy endpoint not present on this BIG-IP version")
        if not resp.ok:
            raise RuntimeError(
                f"POST {url} returned HTTP {resp.status} {resp.reason}: {body_text.strip()}"
            )
        task = json.loads(body_text)

    task_id = task.get("id")
    if not task_id:
        raise RuntimeError(f"No task id in autodeploy response: {task}")

    task_url = f"{url}/{task_id}"
    log.info(tag(host, f"qkview task created  (id={task_id})"))
    log.info(tag(host, f"Polling for completion every {POLL_INTERVAL}s  →  GET {task_url}"))

    started = time.monotonic()
    poll_num = 0

    while True:
        await asyncio.sleep(POLL_INTERVAL)
        poll_num += 1
        elapsed = int(time.monotonic() - started)
        mins, secs = divmod(elapsed, 60)

        async with session.get(
            task_url, auth=auth, ssl=ssl_ctx,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as resp:
            body_text = await resp.text()
            resp.raise_for_status()
            task = json.loads(body_text)

        status = task.get("status", "UNKNOWN").upper()
        log.info(tag(host, f"  task status: {status}  (poll #{poll_num}, {mins}m {secs:02d}s elapsed)"))

        if status in _AUTODEPLOY_DONE:
            log.debug(tag(host, f"completed task body: {json.dumps(task, indent=2)}"))

            # qkviewUri is the authoritative download link returned by the device.
            # It contains 'localhost' as the host — replace it with the real address.
            qkview_uri = task.get("qkviewUri", "")
            if not qkview_uri:
                raise RuntimeError(
                    f"Task SUCCEEDED but qkviewUri is missing from response: {task}"
                )
            download_url = (
                qkview_uri
                .replace("https://localhost", f"https://{host}")
                .replace("http://localhost",  f"https://{host}")
            )
            actual = Path(download_url.split("?")[0]).name

            log.info(tag(host, f"qkview task completed"))
            log.info(tag(host, f"  qkviewUri     : {qkview_uri}"))
            log.info(tag(host, f"  download URL  : {download_url}"))
            log.info(tag(host, f"  filename      : {actual}"))
            return actual, download_url

        if status in _AUTODEPLOY_FAILED:
            error_msg = task.get("errorMessage") or task.get("message") or str(task)
            raise RuntimeError(f"qkview task failed: status={status}  {error_msg}")

        if elapsed >= POLL_MAX_WAIT:
            raise RuntimeError(
                f"qkview task timed out after {elapsed // 60}m {elapsed % 60}s"
            )



async def generate_qkview(session: aiohttp.ClientSession, host: str,
                           auth: aiohttp.BasicAuth,
                           ssl_ctx: ssl.SSLContext) -> tuple[str, str]:
    """Trigger qkview generation on a BIG-IP device via the REST API only.

    Uses /mgmt/cm/autodeploy/qkview (async task API): POST to create the task,
    poll GET until complete, probe the returned qkviewUri to confirm the file
    is reachable and log its size.

    Returns (filename, download_url).
    """
    if _looks_like_ip(host):
        device_name = await get_device_hostname(session, host, auth, ssl_ctx)
    else:
        device_name = host

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_host = _safe_filename_part(device_name)
    filename = f"qkview_{safe_host}_{ts}.tar.qkview"

    log.info(tag(host, "Running qkview  (this typically takes 5–15 minutes, please wait)"))

    filename, download_url = await _qkview_via_autodeploy(session, host, auth, ssl_ctx, filename)

    # Probe the download URL with a zero-byte range request to confirm the
    # file is reachable and to capture its total size before downloading.
    log.info(tag(host, "Verifying qkview is accessible via download URL"))
    log.info(tag(host, f"  probe: GET {download_url}"))
    async with session.get(
        download_url, auth=auth, ssl=ssl_ctx,
        headers={"Content-Range": "0-0/*"},
        timeout=aiohttp.ClientTimeout(total=30),
    ) as resp:
        log.info(tag(host, f"  probe response: HTTP {resp.status} {resp.reason}"))
        if not resp.ok:
            raise RuntimeError(
                f"qkview download URL not accessible "
                f"(HTTP {resp.status} {resp.reason}): {download_url}"
            )
        cr = resp.headers.get("Content-Range", "")
        try:
            total_bytes = int(cr.split("/")[-1])
            size_str = f"{total_bytes / (1024 * 1024):.1f} MiB"
        except (ValueError, IndexError):
            size_str = "size unknown"

    log.info(tag(host, f"qkview confirmed accessible: {filename}  ({size_str})"))
    return filename, download_url


async def download_qkview(session: aiohttp.ClientSession, host: str,
                           auth: aiohttp.BasicAuth, ssl_ctx: ssl.SSLContext,
                           remote_filename: str, download_url: str,
                           output_dir: str) -> Path:
    """Download a qkview file from BIG-IP using the chunked file-transfer API.

    Uses download_url directly (derived from the qkviewUri field in the
    completed autodeploy task).  BIG-IP caps each range response at ~1 MiB,
    so successive range requests are issued until the file is complete.
    """
    local_path = Path(output_dir) / remote_filename
    url = download_url

    log.info(tag(host, f"Initiating download  →  GET {url}"))
    log.info(tag(host, f"Saving to: {local_path.resolve()}"))

    start = 0
    total_size: int | None = None
    bytes_written = 0
    chunk_count = 0

    with open(local_path, "wb") as fh:
        while True:
            end = start + BIGIP_CHUNK_SIZE - 1
            # Clamp end to the last byte of the file once the size is known.
            # This prevents sending an out-of-bounds range on the final chunk,
            # which causes some BIG-IP endpoints to return 400 instead of 416.
            if total_size is not None:
                end = min(end, total_size - 1)
            range_hdr = f"{start}-{end}/*" if total_size is None else f"{start}-{end}/{total_size}"

            async with session.get(
                url,
                auth=auth,
                ssl=ssl_ctx,
                headers={"Content-Range": range_hdr},
                timeout=aiohttp.ClientTimeout(total=300),
            ) as resp:
                # 416 = range not satisfiable (standard end-of-file signal).
                # 400 = this endpoint's non-standard end-of-file signal when the
                #       requested range starts at or past the file boundary.
                if resp.status in (400, 416) and bytes_written > 0:
                    log.debug(tag(host, f"Server returned HTTP {resp.status} — download complete"))
                    break

                if chunk_count == 0:
                    log.info(tag(host, f"Download started  (HTTP {resp.status} {resp.reason})"))

                resp.raise_for_status()

                chunk = await resp.read()
                fh.write(chunk)
                bytes_written += len(chunk)
                chunk_count += 1

                # Parse Content-Range response header to learn the file size
                # and where we are: "bytes 0-1048575/52428800"
                cr = resp.headers.get("Content-Range", "")
                if cr:
                    try:
                        range_part, size_part = cr.replace("bytes ", "").split("/")
                        if size_part != "*":
                            total_size = int(size_part)
                        end_received = int(range_part.split("-")[1])
                    except (ValueError, IndexError):
                        end_received = start + len(chunk) - 1

                    if total_size is not None:
                        pct = bytes_written / total_size * 100
                        total_mb = total_size / (1024 * 1024)
                        done_mb = bytes_written / (1024 * 1024)
                        log.info(tag(host, f"  Downloading ... {done_mb:.1f} / {total_mb:.1f} MiB  ({pct:.1f}%)"))
                    else:
                        log.info(tag(host, f"  Downloading ... {bytes_written / (1024*1024):.1f} MiB received"))

                    if total_size is not None and end_received >= total_size - 1:
                        break

                    start = end_received + 1
                else:
                    # No Content-Range header → single-response download
                    log.info(tag(host, f"  Received {bytes_written / (1024*1024):.1f} MiB (single response)"))
                    break

    size_mb = bytes_written / (1024 * 1024)
    log.info(tag(host, f"Download complete: {size_mb:.1f} MiB written to {local_path}"))
    return local_path


# ---------------------------------------------------------------------------
# iHealth helpers
# ---------------------------------------------------------------------------

async def _get_ihealth_token(client_id: str, client_secret: str,
                             proxy: str | None = None,
                             proxy_auth: aiohttp.BasicAuth | None = None) -> str:
    """Obtain an OAuth2 Bearer token from the F5 iHealth token endpoint.

    Uses the client_credentials grant with HTTP Basic auth (Base64-encoded
    client_id:client_secret).  Returns the raw access_token string.

    *proxy* is an optional HTTP proxy URL (e.g. ``http://proxy.corp.com:8080``).
    *proxy_auth* is an optional :class:`aiohttp.BasicAuth` for proxy authentication.
    """
    log.info(f"[iHealth] Requesting OAuth2 Bearer token  →  POST {IHEALTH_TOKEN_URL}")
    if proxy:
        log.info(f"[iHealth] Using proxy: {proxy}")

    encoded = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    headers = {
        "Authorization": f"Basic {encoded}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "Cache-Control": "no-cache",
    }
    data = {"grant_type": "client_credentials", "scope": "ihealth"}

    async with aiohttp.ClientSession() as session:
        async with session.post(
            IHEALTH_TOKEN_URL,
            headers=headers,
            data=data,
            proxy=proxy,
            proxy_auth=proxy_auth,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as resp:
            body_text = await resp.text()
            log.info(f"[iHealth] Token response: HTTP {resp.status} {resp.reason}")
            if not resp.ok:
                hint = ""
                if resp.status == 401:
                    hint = (
                        "\n\nHINT: HTTP 401 usually means the credentials are not valid OAuth2 "
                        "API credentials.  The --ihealth-client-id and --ihealth-client-secret "
                        "values must be an OAuth2 Client ID and Client Secret generated from the "
                        "F5 iHealth portal — NOT your iHealth/F5 portal username and password.  "
                        "To create API credentials, follow the instructions in "
                        "https://my.f5.com/manage/s/article/K000130498"
                    )
                raise RuntimeError(
                    f"iHealth token request failed: HTTP {resp.status} {resp.reason}: "
                    f"{body_text.strip()}{hint}"
                )
            try:
                body = json.loads(body_text)
            except json.JSONDecodeError:
                raise RuntimeError(
                    f"Token endpoint returned non-JSON response "
                    f"(HTTP {resp.status}): {body_text[:200].strip()}"
                )

    token = body.get("access_token", "")
    if not token:
        raise RuntimeError(f"No access_token in iHealth token response: {body}")

    log.info("[iHealth] Bearer token obtained successfully")
    return token


async def upload_to_ihealth(local_path: Path,
                             client_id: str,
                             client_secret: str,
                             description: str = "",
                             support_case: str = "",
                             proxy: str | None = None,
                             proxy_auth: aiohttp.BasicAuth | None = None) -> str:
    """Authenticate to F5 iHealth then upload a qkview file.

    Fetches a fresh OAuth2 Bearer token immediately before uploading so that
    authentication only occurs after the qkview has been generated and
    downloaded.  Returns the URL of the newly created iHealth qkview resource.

    *proxy* is an optional HTTP proxy URL (e.g. ``http://proxy.corp.com:8080``).
    *proxy_auth* is an optional :class:`aiohttp.BasicAuth` for proxy authentication.
    """
    filename = local_path.name
    file_size_mb = local_path.stat().st_size / (1024 * 1024)

    log.info(f"[iHealth] Authenticating with iHealth OAuth2")
    bearer_token = await _get_ihealth_token(client_id, client_secret,
                                             proxy=proxy, proxy_auth=proxy_auth)

    log.info(f"[iHealth] Connecting to F5 iHealth API: {IHEALTH_UPLOAD_URL}")
    log.info(f"[iHealth] Uploading {filename}  ({file_size_mb:.1f} MiB)")
    if support_case:
        log.info(f"[iHealth] Support case: {support_case}")
    if description:
        log.info(f"[iHealth] Description: {description}")
    if proxy:
        log.info(f"[iHealth] Using proxy: {proxy}")
    log.info(f"[iHealth] POST {IHEALTH_UPLOAD_URL}")

    headers = {
        "Authorization": f"Bearer {bearer_token}",
        "Accept": IHEALTH_ACCEPT_HDR,
    }

    async with aiohttp.ClientSession() as session:
        with open(local_path, "rb") as fh:
            form = aiohttp.FormData()
            # Metadata fields
            form.add_field("visible_in_gui", "True")
            if description:
                form.add_field("description", description)
            if support_case:
                form.add_field("f5_support_case", support_case)
            # File payload — must be last
            form.add_field(
                "qkview",
                fh,
                filename=filename,
                content_type="application/octet-stream",
            )
            async with session.post(
                IHEALTH_UPLOAD_URL,
                headers=headers,
                data=form,
                proxy=proxy,
                proxy_auth=proxy_auth,
                timeout=aiohttp.ClientTimeout(total=QKVIEW_TIMEOUT),
            ) as resp:
                log.info(f"[iHealth] API response: HTTP {resp.status} {resp.reason}")
                resp.raise_for_status()
                # iHealth returns 303 See Other with a Location header pointing
                # to the new qkview resource.
                location = resp.headers.get("Location", "")
                body_text = await resp.text()
                qkview_url = location or body_text.strip()

    log.info(f"[iHealth] Upload accepted: {filename}")
    log.info(f"[iHealth] qkview URL: {qkview_url}")
    return qkview_url


def move_to_completed(local_path: Path, completed_directory: str) -> Path:
    """Move a successfully-uploaded qkview file into a "completed" subdirectory.

    The subdirectory is created (if needed) as a child of *local_path*'s
    current parent directory — i.e. wherever the file happened to be
    (the download directory in normal/--collect-only mode, or wherever it
    was found when scanned in --upload-only mode) — and named
    *completed_directory*.  Returns the file's new path.
    """
    dest_dir = local_path.parent / completed_directory
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / local_path.name
    shutil.move(str(local_path), str(dest_path))
    return dest_path


# ---------------------------------------------------------------------------
# Per-device orchestration
# ---------------------------------------------------------------------------

async def collect_qkview(host: str,
                          username: str,
                          password: str,
                          output_dir: str,
                          step_total: int = 3,
                          cpu_threshold: float | None = None) -> dict:
    """Connect to a single BIG-IP device, generate a qkview, and download it.

    Steps:
      1. Connect and authenticate
      2. (optional) Wait for 5-minute average CPU to drop below cpu_threshold
      3. Generate qkview on device
      4. Download qkview to local disk

    This is the "collect" half of the pipeline (used directly by
    --collect-only, and internally by :func:`process_device` for the full
    generate → download → upload pipeline).

    If *cpu_threshold* is set, qkview generation is held off until the
    device's 5-minute average CPU utilization is below that percentage (see
    :func:`wait_for_cpu_below_threshold`); if it never drops below threshold
    within the wait budget, this device fails (others are unaffected).

    Returns a result dict with keys: host, local_path, error.
    """
    result = {"host": host, "local_path": None, "error": None}
    auth = aiohttp.BasicAuth(username, password)
    ssl_ctx = bigip_ssl_ctx()

    try:
        # Each device gets its own aiohttp session so connection pools are
        # independent and a failure on one device cannot affect others.
        connector = aiohttp.TCPConnector(ssl=ssl_ctx)
        async with aiohttp.ClientSession(connector=connector) as session:

            # ----------------------------------------------------------------
            log.info(tag(host, f"━━  STEP 1/{step_total}  Connect & authenticate"))
            # ----------------------------------------------------------------
            device_info = await verify_connection(session, host, auth, ssl_ctx)
            platform  = device_info.get("platform", "unknown platform")
            version   = device_info.get("version", "unknown version")
            hostname  = device_info.get("hostname", host)
            log.info(tag(host, f"Device info: hostname={hostname}  platform={platform}  version={version}"))

            # ----------------------------------------------------------------
            if cpu_threshold is not None:
                log.info(tag(
                    host,
                    f"Checking 5-minute average CPU utilization "
                    f"(must be below {cpu_threshold:.1f}% to proceed)"
                ))
                await wait_for_cpu_below_threshold(session, host, auth, ssl_ctx, cpu_threshold)

            # ----------------------------------------------------------------
            log.info(tag(host, f"━━  STEP 2/{step_total}  Generate qkview"))
            # ----------------------------------------------------------------
            remote_filename, download_url = await generate_qkview(session, host, auth, ssl_ctx)

            # ----------------------------------------------------------------
            log.info(tag(host, f"━━  STEP 3/{step_total}  Download qkview"))
            # ----------------------------------------------------------------
            local_path = await download_qkview(
                session, host, auth, ssl_ctx, remote_filename, download_url, output_dir
            )
            result["local_path"] = str(local_path)

    except aiohttp.ClientResponseError as exc:
        msg = f"HTTP {exc.status} {exc.message} for {exc.request_info.url}"
        log.error(tag(host, f"FAILED: {msg}"))
        result["error"] = msg

    except asyncio.TimeoutError:
        msg = "Operation timed out"
        log.error(tag(host, f"FAILED: {msg}"))
        result["error"] = msg

    except Exception as exc:
        log.error(tag(host, f"FAILED: {exc}"))
        result["error"] = str(exc)

    return result


async def process_device(host: str,
                          username: str,
                          password: str,
                          ihealth_client_id: str,
                          ihealth_client_secret: str,
                          ihealth_description: str,
                          ihealth_case: str,
                          output_dir: str,
                          proxy: str | None = None,
                          proxy_auth: aiohttp.BasicAuth | None = None,
                          move_when_complete: bool = False,
                          completed_directory: str | None = None,
                          cpu_threshold: float | None = None) -> dict:
    """Full pipeline for a single BIG-IP device (IP address or hostname).

    Steps:
      1-3. Collect the qkview (see :func:`collect_qkview`) — includes an
           optional CPU-threshold wait if *cpu_threshold* is set
      4. Upload qkview to iHealth

    *proxy* / *proxy_auth* are forwarded to the iHealth upload step only;
    BIG-IP connections go directly (no proxy).

    If *move_when_complete* is set, the local qkview file is moved into the
    *completed_directory* subdirectory (created under its current directory)
    after a successful upload; *result["local_path"]* reflects the file's
    final location.

    Returns a result dict with keys: host, local_path, ihealth_url, error.
    """
    collected = await collect_qkview(
        host, username, password, output_dir,
        step_total=4, cpu_threshold=cpu_threshold,
    )
    result = {**collected, "ihealth_url": None}

    if result["error"]:
        return result

    local_path = Path(result["local_path"])

    try:
        # --------------------------------------------------------------------
        log.info(tag(host, "━━  STEP 4/4  Upload to F5 iHealth"))
        # --------------------------------------------------------------------
        ihealth_url = await upload_to_ihealth(
            local_path,
            client_id=ihealth_client_id,
            client_secret=ihealth_client_secret,
            description=ihealth_description,
            support_case=ihealth_case,
            proxy=proxy,
            proxy_auth=proxy_auth,
        )
        result["ihealth_url"] = ihealth_url

        if move_when_complete:
            moved_path = move_to_completed(local_path, completed_directory)
            log.info(tag(host, f"Moved uploaded qkview to: {moved_path}"))
            result["local_path"] = str(moved_path)

        log.info(tag(host, "━━  All steps complete"))

    except aiohttp.ClientResponseError as exc:
        msg = f"HTTP {exc.status} {exc.message} for {exc.request_info.url}"
        log.error(tag(host, f"FAILED: {msg}"))
        result["error"] = msg

    except asyncio.TimeoutError:
        msg = "Operation timed out"
        log.error(tag(host, f"FAILED: {msg}"))
        result["error"] = msg

    except Exception as exc:
        log.error(tag(host, f"FAILED: {exc}"))
        result["error"] = str(exc)

    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Generate qkview files on F5 BIG-IP devices and upload them to "
            "F5 iHealth for analysis."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    # Device targeting (mutually exclusive; not required in --upload-only mode)
    target = parser.add_mutually_exclusive_group(required=False)
    target.add_argument(
        "-t", "--target",
        metavar="HOST",
        help="IP address or hostname of a single BIG-IP device",
    )
    target.add_argument(
        "-f", "--file",
        metavar="FILE",
        type=Path,
        help=(
            "Path to a text file containing one BIG-IP IP address or hostname "
            "per line (blank lines and lines starting with '#' are ignored)"
        ),
    )

    # BIG-IP credentials (not required in --upload-only mode)
    parser.add_argument(
        "-u", "--username",
        default=None,
        help="BIG-IP admin username (not required with --upload-only)",
    )
    parser.add_argument(
        "-p", "--password",
        default=None,
        help="BIG-IP admin password (prompted securely if omitted)",
    )

    # iHealth OAuth2 credentials
    parser.add_argument(
        "--ihealth-client-id",
        default=None,
        metavar="CLIENT_ID",
        help=(
            "F5 iHealth OAuth2 client ID (prompted if omitted). "
            "Must be an OAuth2 API credential, not your portal username. "
            "See: https://my.f5.com/manage/s/article/K000130498"
        ),
    )
    parser.add_argument(
        "--ihealth-client-secret",
        default=None,
        metavar="CLIENT_SECRET",
        help=(
            "F5 iHealth OAuth2 client secret (prompted securely if omitted). "
            "Must be an OAuth2 API credential, not your portal password. "
            "See: https://my.f5.com/manage/s/article/K000130498"
        ),
    )

    # iHealth upload metadata (optional)
    parser.add_argument(
        "--description",
        metavar="TEXT",
        default="",
        help="Description to attach to the iHealth qkview upload (optional)",
    )
    parser.add_argument(
        "--case",
        metavar="CASE_NUM",
        default="",
        help="F5 support case number to associate with the upload, e.g. C12345678 (optional)",
    )

    # Proxy settings (iHealth traffic only; BIG-IP connections are always direct)
    parser.add_argument(
        "--proxy-host",
        metavar="HOST[:PORT]",
        default=None,
        help=(
            "HTTP proxy hostname or HOST:PORT for iHealth traffic "
            "(e.g. proxy.corp.com or proxy.corp.com:8080). "
            "BIG-IP connections always go direct. "
            "Port defaults to 8080 when omitted."
        ),
    )
    parser.add_argument(
        "--proxy-port",
        metavar="PORT",
        type=int,
        default=8080,
        help="Proxy port when not embedded in --proxy-host (default: 8080)",
    )
    parser.add_argument(
        "--proxy-user",
        metavar="USER",
        default=None,
        help="Username for proxy authentication (optional)",
    )
    parser.add_argument(
        "--proxy-pass",
        metavar="PASS",
        default=None,
        help=(
            "Password for proxy authentication "
            "(prompted securely if --proxy-user is set and this is omitted)"
        ),
    )

    # Output
    parser.add_argument(
        "-o", "--output-dir", "--directory",
        dest="output_dir",
        metavar="DIR",
        default=DEFAULT_OUTPUT_DIR,
        help=(
            f"Local directory to download qkview files into (used by normal "
            f"and --collect-only runs), and the directory scanned by "
            f"--upload-only (default: {DEFAULT_OUTPUT_DIR!r})"
        ),
    )

    # Mode selection: full pipeline (default), collect-only, or upload-only.
    # Mutually exclusive — each is a distinct half (or whole) of the pipeline.
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--collect-only",
        action="store_true",
        help=(
            "Generate and download qkviews from the target device(s) into "
            "--directory, but do NOT upload them to iHealth.  iHealth "
            "credentials are not required in this mode.  Pairs with a later "
            "--upload-only run over the same --directory."
        ),
    )
    mode.add_argument(
        "--upload-only",
        action="store_true",
        help=(
            "Skip qkview generation and download.  Upload all *.tar.qkview "
            "files found in --directory to iHealth.  BIG-IP credentials and "
            "-t/-f are not required in this mode."
        ),
    )
    parser.add_argument(
        "-c", "--concurrency",
        metavar="N",
        type=int,
        default=1,
        help=(
            "Maximum number of devices (or uploads in --upload-only mode) to "
            "process simultaneously (default: 1 — sequential).  Increase to "
            "speed up large batches, e.g. -c 5 to process five devices at once."
        ),
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug logging",
    )

    # Pre-generation CPU gate
    parser.add_argument(
        "--max-cpu",
        metavar="PCT",
        type=float,
        default=None,
        help=(
            "Only proceed with qkview generation once the device's "
            "5-minute average CPU utilization is below PCT (0-100).  Polls "
            f"/mgmt/tm/sys/cpu every {CPU_POLL_INTERVAL}s, waiting up to "
            f"{CPU_POLL_MAX_WAIT // 60} minutes for CPU to drop before "
            "giving up on that device (other devices are unaffected).  "
            "Optional; not valid with --upload-only, since no device is "
            "queried in that mode."
        ),
    )

    # Post-upload housekeeping
    parser.add_argument(
        "--move-when-complete",
        action="store_true",
        help=(
            "After a qkview is successfully uploaded to iHealth, move it into "
            "a subdirectory (named by --completed-directory) created under "
            "the directory it currently lives in, instead of leaving it in "
            "place.  Optional; requires --completed-directory when set.  Not "
            "valid with --collect-only, since that mode never uploads."
        ),
    )
    parser.add_argument(
        "--completed-directory",
        metavar="DIR",
        default=None,
        help=(
            "Name of the subdirectory to move successfully-uploaded qkview "
            "files into (created under the qkview's own directory).  "
            "Required when --move-when-complete is set; ignored otherwise."
        ),
    )

    args = parser.parse_args()

    if args.move_when_complete and not args.completed_directory:
        parser.error("--completed-directory is required when --move-when-complete is set")
    if args.move_when_complete and args.collect_only:
        parser.error(
            "--move-when-complete has no effect with --collect-only "
            "(no upload happens in that mode)"
        )

    if args.max_cpu is not None:
        if not (0 < args.max_cpu <= 100):
            parser.error("--max-cpu must be greater than 0 and less than or equal to 100")
        if args.upload_only:
            parser.error(
                "--max-cpu has no effect with --upload-only "
                "(no device is queried in that mode)"
            )

    return args


def load_targets(path: Path) -> list[str]:
    """Read BIG-IP targets (IP addresses or hostnames) from a file.

    One entry per line.  Blank lines and lines starting with '#' are ignored.
    """
    targets = []
    with open(path) as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    if not targets:
        raise ValueError(f"No targets found in {path}")
    return targets


def resolve_credentials(args: argparse.Namespace) -> None:
    """Prompt interactively for any credentials not supplied on the command line.

    Uses :func:`getpass.getpass` so that secrets are never echoed to the
    terminal.  Exits with an error if the user provides an empty value for a
    required secret.

    In --upload-only mode BIG-IP credentials are not needed and are skipped.
    In --collect-only mode iHealth credentials are not needed and are skipped.
    """
    if not args.upload_only:
        if not args.username:
            log.error(
                "BIG-IP username (-u/--username) is required unless --upload-only is set."
            )
            sys.exit(1)
        if not args.target and not args.file:
            log.error(
                "Specify a target device (-t/--target) or a device file (-f/--file), "
                "or use --upload-only to upload existing qkview files."
            )
            sys.exit(1)
        if args.password is None:
            args.password = getpass.getpass(f"BIG-IP password for '{args.username}': ")
            if not args.password:
                log.error("BIG-IP password is required.")
                sys.exit(1)

    if args.collect_only:
        # Collecting qkviews only — no iHealth interaction happens, so don't
        # bother the user for OAuth2 credentials they don't need.
        return

    if args.ihealth_client_id is None:
        args.ihealth_client_id = input("iHealth OAuth2 Client ID: ").strip()
        if not args.ihealth_client_id:
            log.error(
                "iHealth OAuth2 Client ID is required.  "
                "Generate API credentials at the iHealth portal — "
                "see https://my.f5.com/manage/s/article/K000130498"
            )
            sys.exit(1)

    if args.ihealth_client_secret is None:
        args.ihealth_client_secret = getpass.getpass("iHealth OAuth2 Client Secret: ")
        if not args.ihealth_client_secret:
            log.error(
                "iHealth OAuth2 Client Secret is required.  "
                "Generate API credentials at the iHealth portal — "
                "see https://my.f5.com/manage/s/article/K000130498"
            )
            sys.exit(1)

    # Proxy password: prompt only when a proxy user is set but no password given
    if args.proxy_user and args.proxy_pass is None:
        args.proxy_pass = getpass.getpass(
            f"Proxy password for '{args.proxy_user}' at {args.proxy_host}: "
        )
        # Empty proxy password is allowed (some proxies don't require one)


# ---------------------------------------------------------------------------
# Proxy helpers
# ---------------------------------------------------------------------------

def build_proxy(args: argparse.Namespace) -> tuple[str | None, aiohttp.BasicAuth | None]:
    """Build an aiohttp-compatible proxy URL and optional BasicAuth from CLI args.

    Returns ``(proxy_url, proxy_auth)`` where either may be ``None`` if no
    proxy was configured.

    *proxy_url* is an ``http://`` URL — aiohttp requires the scheme even for
    HTTPS destinations routed through an HTTP CONNECT proxy.
    """
    if not args.proxy_host:
        return None, None

    host = args.proxy_host
    # If the user embedded a port in --proxy-host (e.g. "proxy.corp.com:3128"),
    # use it as-is; otherwise append --proxy-port.
    if ":" in host:
        proxy_url = f"http://{host}"
    else:
        proxy_url = f"http://{host}:{args.proxy_port}"

    proxy_auth: aiohttp.BasicAuth | None = None
    if args.proxy_user:
        proxy_auth = aiohttp.BasicAuth(args.proxy_user, args.proxy_pass or "")

    log.info(
        f"Proxy configured for iHealth traffic: {proxy_url}"
        + (f"  (user: {args.proxy_user})" if args.proxy_user else "")
    )
    return proxy_url, proxy_auth


# ---------------------------------------------------------------------------
# Collect-only / Upload-only modes
# ---------------------------------------------------------------------------

async def _bounded(sem: asyncio.Semaphore, coro):
    """Run *coro* while holding *sem*, enforcing the concurrency limit."""
    async with sem:
        return await coro


async def collect_only_mode(devices: list[str],
                             username: str,
                             password: str,
                             output_dir: Path,
                             concurrency: int = 1,
                             cpu_threshold: float | None = None) -> list[dict]:
    """Generate and download qkviews from *devices* without uploading to iHealth.

    Runs :func:`collect_qkview` for each device, up to *concurrency* devices
    simultaneously.  Files are saved into *output_dir*, which can later be fed
    to --upload-only (same --directory) to complete the pipeline.

    If *cpu_threshold* is set, each device waits for its own 5-minute average
    CPU to drop below that percentage before qkview generation begins.

    Returns a list of result dicts with keys: host, local_path, error.
    """
    sem = asyncio.Semaphore(concurrency)
    tasks = [
        _bounded(sem, collect_qkview(
            host, username, password, str(output_dir),
            cpu_threshold=cpu_threshold,
        ))
        for host in devices
    ]
    return await asyncio.gather(*tasks)


# File extensions recognised as qkview archives
_QKVIEW_GLOBS = ["*.tar.qkview", "*.qkview"]


async def upload_only_mode(output_dir: Path,
                            client_id: str,
                            client_secret: str,
                            description: str,
                            support_case: str,
                            proxy: str | None = None,
                            proxy_auth: aiohttp.BasicAuth | None = None,
                            concurrency: int = 1,
                            move_when_complete: bool = False,
                            completed_directory: str | None = None) -> list[dict]:
    """Discover and upload all qkview files found in *output_dir* to iHealth.

    Scans *output_dir* for files matching ``*.tar.qkview`` and ``*.qkview``
    (deduplicated so that ``*.tar.qkview`` files aren't counted twice), then
    uploads up to *concurrency* files simultaneously.

    *proxy* / *proxy_auth* are forwarded to every :func:`upload_to_ihealth` call.

    If *move_when_complete* is set, each successfully-uploaded file is moved
    into the *completed_directory* subdirectory of *output_dir* afterwards.

    Returns a list of result dicts with keys: file, ihealth_url, error.
    """
    seen: set[Path] = set()
    qkview_files: list[Path] = []
    for pattern in _QKVIEW_GLOBS:
        for p in sorted(output_dir.glob(pattern)):
            if p not in seen:
                seen.add(p)
                qkview_files.append(p)

    if not qkview_files:
        log.warning(
            f"[upload-only] No qkview files found in {output_dir.resolve()}  "
            f"(patterns: {', '.join(_QKVIEW_GLOBS)})"
        )
        return []

    log.info(f"[upload-only] Found {len(qkview_files)} qkview file(s) to upload:")
    for f in qkview_files:
        size_mb = f.stat().st_size / (1024 * 1024)
        log.info(f"[upload-only]   {f.name}  ({size_mb:.1f} MiB)")

    sem = asyncio.Semaphore(concurrency)
    upload_tasks = [
        _bounded(sem, upload_to_ihealth(f, client_id, client_secret, description,
                                         support_case, proxy=proxy, proxy_auth=proxy_auth))
        for f in qkview_files
    ]
    raw = await asyncio.gather(*upload_tasks, return_exceptions=True)

    results = []
    for f, outcome in zip(qkview_files, raw):
        if isinstance(outcome, Exception):
            log.error(f"[upload-only] FAILED {f.name}: {outcome}")
            results.append({"file": str(f), "ihealth_url": None, "error": str(outcome)})
        else:
            final_path = f
            if move_when_complete:
                final_path = move_to_completed(f, completed_directory)
                log.info(f"[upload-only] Moved uploaded qkview to: {final_path}")
            results.append({"file": str(final_path), "ihealth_url": outcome, "error": None})
    return results


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def main() -> int:
    args = parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    resolve_credentials(args)

    if args.concurrency < 1:
        log.error("--concurrency must be 1 or greater.")
        return 1

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    proxy_url, proxy_auth = build_proxy(args)

    # ------------------------------------------------------------------ #
    # --upload-only: scan output_dir for existing qkviews and upload them #
    # ------------------------------------------------------------------ #
    if args.upload_only:
        log.info(f"[upload-only] Scanning for qkview files in: {output_dir.resolve()}")
        log.info(f"[upload-only] Concurrent uploads: {args.concurrency}")
        results = await upload_only_mode(
            output_dir=output_dir,
            client_id=args.ihealth_client_id,
            client_secret=args.ihealth_client_secret,
            description=args.description,
            support_case=args.case,
            proxy=proxy_url,
            proxy_auth=proxy_auth,
            concurrency=args.concurrency,
            move_when_complete=args.move_when_complete,
            completed_directory=args.completed_directory,
        )

        if not results:
            return 1

        print()
        print("=" * 72)
        print("  SUMMARY  (upload-only)")
        print("=" * 72)
        success = 0
        for r in results:
            label = Path(r["file"]).name
            if r["error"]:
                status = f"FAILED  — {r['error']}"
            else:
                status = f"OK  →  {r['ihealth_url'] or '(no URL returned)'}"
                success += 1
            print(f"  {label:<50}  {status}")
        print("=" * 72)
        print(f"  {success}/{len(results)} file(s) uploaded successfully")
        print()
        return 0 if success == len(results) else 1

    # ------------------------------------------------------------------ #
    # Normal / --collect-only: resolve target devices from -t or -f      #
    # ------------------------------------------------------------------ #
    if args.target:
        devices = [args.target.strip()]
    else:
        try:
            devices = load_targets(args.file)
        except (OSError, ValueError) as exc:
            log.error(f"Cannot read device list: {exc}")
            return 1

    log.info(f"Processing {len(devices)} device(s): {', '.join(devices)}")
    log.info(f"qkview files will be saved to: {output_dir.resolve()}")
    log.info(
        f"Concurrency: {args.concurrency} "
        f"({'sequential' if args.concurrency == 1 else f'up to {args.concurrency} devices at once'})"
    )

    # ------------------------------------------------------------------ #
    # --collect-only: generate + download qkviews, skip iHealth upload    #
    # ------------------------------------------------------------------ #
    if args.collect_only:
        results = await collect_only_mode(
            devices=devices,
            username=args.username,
            password=args.password,
            output_dir=output_dir,
            concurrency=args.concurrency,
            cpu_threshold=args.max_cpu,
        )

        print()
        print("=" * 72)
        print("  SUMMARY  (collect-only)")
        print("=" * 72)
        success = 0
        for r in results:
            if r["error"]:
                status = f"FAILED  — {r['error']}"
            else:
                status = f"OK  →  {r['local_path']}"
                success += 1
            print(f"  {r['host']:<40}  {status}")
        print("=" * 72)
        print(f"  {success}/{len(results)} device(s) collected successfully")
        print(f"  Upload later with:  --upload-only --directory {output_dir.resolve()}")
        print()
        return 0 if success == len(results) else 1

    # ------------------------------------------------------------------ #
    # Normal mode: generate qkview on each device, download, then upload  #
    # ------------------------------------------------------------------ #
    # Semaphore caps how many devices run simultaneously.
    # iHealth authentication happens inside each device task, after its
    # qkview has been generated and downloaded.
    sem = asyncio.Semaphore(args.concurrency)
    tasks = [
        _bounded(sem, process_device(
            host=host,
            username=args.username,
            password=args.password,
            ihealth_client_id=args.ihealth_client_id,
            ihealth_client_secret=args.ihealth_client_secret,
            ihealth_description=args.description,
            ihealth_case=args.case,
            output_dir=str(output_dir),
            proxy=proxy_url,
            proxy_auth=proxy_auth,
            move_when_complete=args.move_when_complete,
            completed_directory=args.completed_directory,
            cpu_threshold=args.max_cpu,
        ))
        for host in devices
    ]
    results = await asyncio.gather(*tasks)

    # Summary
    print()
    print("=" * 72)
    print("  SUMMARY")
    print("=" * 72)
    success = 0
    for r in results:
        if r["error"]:
            status = f"FAILED  — {r['error']}"
        else:
            status = (
                f"OK\n"
                f"    Local file : {r['local_path']}\n"
                f"    iHealth    : {r['ihealth_url'] or '(not available)'}"
            )
            success += 1
        print(f"  {r['host']:<40}  {status}")
    print("=" * 72)
    print(f"  {success}/{len(results)} device(s) succeeded")
    print()

    return 0 if success == len(results) else 1


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        log.warning("Interrupted by user")
        sys.exit(130)
