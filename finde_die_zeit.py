#!/usr/bin/env python3
import logging
import os
import signal
import smtplib
import sys
from datetime import datetime, timezone
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate
from pathlib import Path
from threading import Event
from typing import Any, Callable, Dict, List, Optional

import click
import requests
import yaml
from anticaptchaofficial.friendlycaptchaproxyless import friendlyCaptchaProxyless
from fake_useragent import UserAgent
from lxml import html

LOG = logging.getLogger(__name__)
formatter = logging.Formatter("%(levelname)s %(asctime)s %(message)s")
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(formatter)
LOG.addHandler(handler)

ALLOWED_FORMATS = ["pdf", "epub"]

# The ePaper site is a Flutter app now; there is no server-rendered HTML left to
# scrape. These are the endpoints its web build talks to: APP_API_BASE_URL from
# the compiled app, and the publication id of DIE ZEIT from the app's
# customer-config.json ("share.publicationSlugs").
API_BASE_URL = "https://zeit-assets.prepublic-edition.de/data"
PUBLICATION_ID = "ZEI"

TERMINATE = Event()


def solve_captcha(anti_captcha_key: str, action_url: str, site_key: str, cookies) -> str:
    solver = friendlyCaptchaProxyless()
    solver.set_key(anti_captcha_key)
    solver.set_website_url(action_url)
    solver.set_website_key(site_key)
    solver.set_cookies(cookies)

    LOG.debug(f"Solving captcha for {action_url} with site key {site_key}")
    token = solver.solve_and_return_solution()
    if token != 0:
        LOG.debug(f"Solved captcha, got token {token}")
        return token
    else:
        LOG.error(f"Error solving captcha: {solver.error_code}")
        sys.exit(1)


def login(username: str, password: str, anti_captcha_api_key: str):
    session = requests.Session()
    session.headers.update({"User-Agent": UserAgent().random})

    init_url = "https://login.zeit.de/realms/zeit-online-public/protocol/openid-connect/auth?client_id=member&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fpremium.zeit.de"

    response = session.get(init_url)
    LOG.debug(f"Forwarded to login paged with status code {response.status_code}")

    tree = html.fromstring(response.text)
    form = tree.xpath('//form[@id="kc-form-login"]')[0]

    site_key = form.xpath('.//div[contains(@class, "frc-captcha")]/@data-sitekey')[0]

    action_url = form.attrib.get("action")
    if action_url.startswith("/"):
        action_url = "https://login.zeit.de" + action_url
    LOG.debug(f"Action URL for login form: {action_url}")

    form_data = {}
    for input_tag in form.xpath(".//input"):
        name = input_tag.attrib.get("name")
        value = input_tag.attrib.get("value", "")
        if name:
            form_data[name] = value

    form_data["username"] = username
    form_data["password"] = password
    form_data["rememberMe"] = "on"

    form_data["frc-captcha-response"] = solve_captcha(
        anti_captcha_api_key, action_url, site_key, session.cookies.get_dict()
    )
    LOG.debug(f"Solved captcha, solution added to form data: {form_data['frc-captcha-response']}")

    LOG.info("Got captcha solution, submitting login form")
    session.post(
        action_url,
        data=form_data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    if not any(c.startswith("zeit_sso_session") for c in session.cookies.get_dict().keys()):
        LOG.error(
            f'SSO cookie not found, login failed. Expected cookie starting with "zeit_sso_session", got '
            f"{session.cookies.get_dict().keys()}"
        )
        sys.exit(1)
    LOG.info("Login successful, got zeit_sso_session cookie")
    return session


def _parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        LOG.debug(f"Could not parse timestamp {value!r}")
        return None


def get_editions(session: requests.Session) -> List[Dict[str, Any]]:
    """Fetch the edition index, newest edition first.

    The index is public - only the epub itself is gated by the SSO session - so
    this also works before logging in.
    """
    url = f"{API_BASE_URL}/publications/{PUBLICATION_ID}/editions.json"
    response = session.get(url)
    if response.status_code != 200:
        LOG.error(f"Could not fetch edition index {url}: HTTP {response.status_code} {response.reason}")
        sys.exit(1)
    try:
        index = response.json()
    except ValueError as e:
        LOG.error(f"Edition index {url} did not return valid JSON: {e}")
        sys.exit(1)
    if not isinstance(index, dict):
        LOG.error(f"Edition index {url} returned {type(index).__name__}, expected a JSON object")
        sys.exit(1)

    now = datetime.now(timezone.utc)
    editions = []
    for key, edition in index.items():
        # The index also carries meta entries such as "_archives", which points
        # at the per-year indices instead of describing an edition.
        if not isinstance(edition, dict) or not edition.get("epubLink"):
            LOG.debug(f"Skipping index entry {key!r}: no epubLink")
            continue
        if edition.get("unpublish"):
            LOG.debug(f"Skipping edition {key!r}: marked as unpublished")
            continue
        published = _parse_timestamp(edition.get("publishingDate"))
        if published is None:
            LOG.debug(f"Skipping edition {key!r}: no usable publishingDate")
            continue
        if published > now:
            LOG.debug(f"Skipping edition {key!r}: publishingDate {published.isoformat()} is in the future")
            continue
        expires = _parse_timestamp(edition.get("expires"))
        if expires is not None and expires < now:
            LOG.debug(f"Skipping edition {key!r}: expired at {expires.isoformat()}")
            continue
        editions.append(edition)

    if not editions:
        LOG.error(f"Edition index {url} contained no published editions")
        sys.exit(1)

    editions.sort(key=lambda e: _parse_timestamp(e["publishingDate"]), reverse=True)
    LOG.debug(f"Found {len(editions)} published editions, newest is {editions[0].get('id')}")
    return editions


def release_name(edition: Dict[str, Any]) -> str:
    """Build the release name, e.g. "DIE ZEIT 54/2026"."""
    name = edition.get("name") or "DIE ZEIT"
    issue_name = edition.get("issueName")
    if not issue_name:
        LOG.error(f"Edition {edition.get('id')} has no issueName, cannot build a release name")
        sys.exit(1)
    return f"{name} {issue_name}"


def get_release(session: requests.Session, release: int) -> Dict[str, Any]:
    """Return the edition metadata of the nth release counted back from the current one."""
    editions = get_editions(session)
    release = release or 0
    if release >= len(editions):
        LOG.error(f"Requested {release} releases back, but the edition index only holds {len(editions)} editions")
        sys.exit(1)
    edition = editions[release]
    LOG.info(
        f"Selected release {release_name(edition)} (id {edition.get('id')}, published {edition.get('publishingDate')})"
    )
    return edition


def check_logged_in(session: requests.Session, edition: Dict[str, Any]) -> bool:
    """Check whether the restored session still has access to the ePaper download."""

    # Cheap precondition only. The cookie that actually authorises the download
    # is zeit_sso_201501, not zeit_sso_session*, so match on the shared prefix
    # rather than re-logging in (and paying for a captcha) over the wrong name.
    if not any(c.startswith("zeit_sso") for c in session.cookies.get_dict().keys()):
        LOG.info("No zeit_sso cookie found, not logged in")
        return False

    url = edition["epubLink"]
    try:
        # The edition index is public, so the epub download itself is the only
        # honest probe: media-delivery.zeit.de answers 401 without a valid SSO
        # session and 200 with one. HEAD keeps it to a single cheap request.
        response = session.head(url, allow_redirects=True)
    except requests.exceptions.RequestException as e:
        LOG.info(f"Failed to verify login against {url}, treating as not logged in: {e}")
        return False
    if response.status_code == 200:
        LOG.info("Session is still valid")
        return True
    if response.status_code in (401, 403):
        LOG.info(f"Got HTTP {response.status_code} for the ePaper download, session expired, not logged in")
        return False
    LOG.info(
        f"Unexpected HTTP {response.status_code} {response.reason} when verifying the session, "
        f"treating as not logged in"
    )
    return False


def get_download_urls(edition: Dict[str, Any], formats: List[str]) -> Dict[str, str]:
    url_map = dict()
    for format in formats:
        if format == "epub":
            url_map[format] = edition["epubLink"]
        elif format == "pdf":
            # The edition PDF is listed in the index but answers 403 even with a
            # valid subscriber session, matching "pdfDownloadEnabled": false in
            # the ePaper app's own config. There is no working PDF source left.
            LOG.error(
                "PDF downloads are no longer offered by the DIE ZEIT ePaper backend, only --format epub still works"
            )
        else:
            LOG.error(f"Unknown format {format}")

    if not url_map:
        LOG.error(f"None of the requested formats ({', '.join(formats)}) can be downloaded")
        sys.exit(1)

    LOG.debug(f"Found download URLs {url_map}")
    return url_map


def fetch_file(session: requests.Session, url: str, release_name: str, format: str, library_path: Path):
    local_filename = f"{release_name}.{format}".replace(" ", "_").replace("/", "-")
    local_file = library_path.joinpath(local_filename)
    if local_file.exists():
        LOG.info(f"Skipping {local_filename} download, already downloaded")
        return local_file

    LOG.info(f"Downloading {url} > {local_file.as_posix()}")
    response = session.get(url=url, stream=True)

    if response.status_code != 200:
        LOG.error(f"Downloading {url} failed with HTTP {response.status_code} {response.reason}")
        return None
    with local_file.open("wb") as f:
        for chunk in response.iter_content(chunk_size=1024):
            if chunk:  # filter out keep-alive new chunks
                f.write(chunk)
    return local_file


def send_mail(
    send_from: str, send_to: str, file: Path, server: str, port: int, smtp_user: str, smtp_password: str, start_tls=True
):

    LOG.info(f"Sending file {file.name} to {send_to}")

    msg = MIMEMultipart()
    msg["From"] = send_from
    msg["To"] = send_to
    msg["Date"] = formatdate(localtime=True)
    msg["Subject"] = file.name

    msg.attach(MIMEText(file.name))

    with file.open("rb") as f:
        part = MIMEApplication(
            _data=f.read(),
        )
        part["Content-Disposition"] = 'attachment; filename="%s"' % file.name
        msg.attach(part)

    smtp = smtplib.SMTP(server, port)
    if start_tls:
        smtp.starttls()
    smtp.login(smtp_user, smtp_password)
    smtp.send_message(msg)
    smtp.close()


def is_sent(filename: str, recipient: str, history_file: Path):
    if not history_file.exists():
        return False
    with history_file.open("r") as f:
        history = yaml.safe_load(f)
        if not history:
            return False
        return history.get(filename, {}).get(recipient, False)


def add_sent(filename: str, recipient: str, history_file: Path):
    now = datetime.now(timezone.utc)
    if history_file.exists():
        with history_file.open("r") as f:
            history = yaml.safe_load(f)
            if not history:
                history = {}
    else:
        history = {}
    history.setdefault(filename, {})
    history[filename][recipient] = now
    with history_file.open("w") as f:
        yaml.dump(history, f)


def send_email_if_not_done_already(
    history_file: Path,
    file: Path,
    recipients: List[str],
    send_from: str,
    smtp_server: str,
    smtp_port: int,
    smtp_user: str,
    smtp_password: str,
    start_tls=True,
    force_send=False,
):
    for recipient in set(recipients):
        if force_send:
            LOG.info(f"Always sending {file.name} email to {recipient}.")
        else:
            if is_sent(file.name, recipient, history_file):
                LOG.info(f"Already sent {file.name} email to {recipient}")
                continue
            send_mail(send_from, recipient, file, smtp_server, smtp_port, smtp_user, smtp_password, start_tls)
            add_sent(file.name, recipient, history_file)


# The prefix lives here rather than only in the __main__ call below: the
# installed console script calls group() directly, so anything passed at
# __main__ never applies to the entrypoint the container actually runs.
@click.group(context_settings={"auto_envvar_prefix": "FINDE_DIE_ZEIT"})
@click.option("--email", type=str, required=True, help="Email of your Zeit Premium account")
@click.option("--password", type=str, required=True, help="Password")
@click.option(
    "--format",
    type=click.Choice(ALLOWED_FORMATS, case_sensitive=False),
    multiple=True,
    required=True,
    help="Format to download",
)
@click.option(
    "--log-level",
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]),
    default="INFO",
    help="Log level",
)
@click.option(
    "--library-path",
    type=click.Path(dir_okay=True, file_okay=False),
    required=True,
    default="Die_Zeit",
    help="Path to library",
)
@click.option(
    "--anti-captcha-api-key",
    type=str,
    default=None,
)
@click.pass_context
def group(ctx, **kwargs):
    LOG.setLevel(kwargs.pop("log_level"))
    ctx.ensure_object(dict)
    library_path = kwargs["library_path"] = Path(kwargs["library_path"])
    if not library_path.exists():
        library_path.mkdir()
    ctx.obj.update(kwargs)


@group.command()
@click.option(
    "--release-date",
    type=click.DateTime(formats=["%Y-%m-%d", "%d.%m.%Y"]),
    help="Use a release date instead of a relase number",
)
@click.option(
    "--previous-release",
    type=click.IntRange(0, 52),
    help="Download the nth release from the current one, the current one is 0",
)
@click.option(
    "--session-file",
    type=click.Path(dir_okay=False, file_okay=True, path_type=Path),
    required=False,
    help="Path to session file, will be created if not exists",
)
@click.pass_context
def now(ctx, **kwargs):
    """Download the Zeit epaper right here, right now"""

    if kwargs["release_date"] and kwargs["previous_release"]:
        LOG.error("Please specify either --release-date or --previous-release, not both")
        sys.exit(1)
    kwargs.update(ctx.obj)
    _download(**kwargs)


def _download(
    email: str,
    password: str,
    format: List[str],
    release_date: datetime,
    previous_release: int,
    library_path: Path,
    anti_captcha_api_key: str,
    session_file: Optional[Path] = None,
):

    session = requests.Session()
    if restored_session := session_file and session_file.exists():
        LOG.debug(f"Loading session from {session_file}")
        data = yaml.safe_load(session_file.read_text())
        if not data:
            data = {}
            LOG.warning(f"Session file {session_file} is empty, logging in again")
            restored_session = False
        headers = data.get("headers", {})
        cookies = data.get("cookies", {})
        session.cookies.update(requests.utils.cookiejar_from_dict(cookies))
        session.headers.update(headers)
    else:
        session.headers.update({"User-Agent": UserAgent().random})

    # The edition index needs no session, so pick the release first: it gives
    # check_logged_in() a URL to probe and avoids a login when nothing is new.
    edition = get_release(session, previous_release)
    name = release_name(edition)

    if not restored_session or not check_logged_in(session, edition):
        LOG.info("Session not restored or not logged in, logging in now")
        if restored_session:
            session_file.unlink()
        session = login(email, password, anti_captcha_api_key)
        # Persist right away: every step below can fail, and an unsaved session
        # means the next run pays for another captcha solve.
        save_session(session, session_file)

    download_urls = get_download_urls(edition, format)
    local_filenames = [
        local_file
        for local_file in (
            fetch_file(session, url, name, format, library_path) for format, url in download_urls.items()
        )
        if local_file
    ]
    save_session(session, session_file)
    return local_filenames


def save_session(session: requests.Session, session_file: Optional[Path]):
    if not session_file:
        return
    LOG.info(f"Saving session to {session_file}")
    yaml_data = yaml.safe_dump(
        {"headers": dict(session.headers), "cookies": dict(requests.utils.dict_from_cookiejar(session.cookies))}
    )
    with session_file.open("wb") as f:
        f.write(yaml_data.encode())


def sig_received(signo, _frame):
    LOG.info(f"Received {signo}, terminating")
    TERMINATE.set()


@group.command()
@click.option("--interval", type=int, default=4, help="Check for new releases every n hours")
@click.pass_context
def wait_for_next_release(ctx, interval: int, **kwargs):
    """Wait for the next "Die Zeit" epaper release and download it"""
    kwargs.update(ctx.obj)
    _wait_for_next_release(interval, **kwargs)


def _wait_for_next_release(
    interval: int, file_handler_func: Optional[Callable] = None, file_handler_args: Dict[str, Any] = dict(), **kwargs
):
    for sig in ("SIGTERM", "SIGHUP", "SIGINT"):
        signal.signal(getattr(signal, sig), sig_received)

    kwargs["previous_release"] = 0
    kwargs["release_date"] = None
    wait = interval * 60 * 60
    while not TERMINATE.is_set():
        files = _download(**kwargs)
        for file in files:
            if file_handler_func:
                LOG.debug(f"Calling file handler function with {file}")
                file_handler_func(file=file, **file_handler_args)
        LOG.info(f"Waiting {wait} seconds")
        TERMINATE.wait(wait)


@group.command()
@click.option("--interval", type=int, default=4, help="Check for new releases every n hours")
@click.option("--force-send", is_flag=True, default=False, help="Send email even if already sent")
@click.option(
    "--recipients",
    type=str,
    multiple=True,
    required=True,
    help="Email addresses of recipients",
    envvar="FINDE_DIE_ZEIT_RECIPIENTS",
)
@click.option("--send-from", type=str, required=True, help="Email address of sender", envvar="FINDE_DIE_ZEIT_SEND_FROM")
@click.option("--smtp-server", type=str, required=True, help="SMTP server", envvar="FINDE_DIE_ZEIT_SMTP_SERVER")
@click.option("--smtp-port", type=int, required=True, default=587, help="SMTP port", envvar="FINDE_DIE_ZEIT_SMTP_PORT")
@click.option(
    "--smtp-user",
    type=str,
    required=False,
    help="SMTP user, default will be set to --send-from",
    envvar="FINDE_DIE_ZEIT_SMTP_USER",
)
@click.option("--smtp-password", type=str, required=True, help="SMTP password", envvar="FINDE_DIE_ZEIT_SMTP_PASSWORD")
@click.option("--start-tls", is_flag=True, default=False, help="Use STARTTLS", envvar="FINDE_DIE_ZEIT_SMTP_STARTTLS")
@click.option(
    "--history-file",
    type=click.Path(dir_okay=False),
    required=True,
    default="history.yaml",
    help="Path to history file",
)
@click.pass_context
def wait_for_next_release_and_send(ctx, interval: int, **kwargs):
    """Same as "wait-for-next-release" but will send it to a list of mail recipients - most likely
    a list of kindle emails"""

    kwargs["history_file"] = Path(kwargs["history_file"])

    if os.environ.get("FINDE_DIE_ZEIT_SESSION_FILE"):
        ctx.obj["session_file"] = Path(os.environ["FINDE_DIE_ZEIT_SESSION_FILE"])

    if not kwargs["smtp_user"]:
        kwargs["smtp_user"] = kwargs["send_from"]

    file_handler_func = send_email_if_not_done_already

    _wait_for_next_release(interval, file_handler_func=file_handler_func, file_handler_args=kwargs, **ctx.obj)


if __name__ == "__main__":
    group()
