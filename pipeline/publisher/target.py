"""Where the Publisher writes: the site's documents by path. A local folder in the tests."""

import os
from pathlib import Path
from urllib.parse import urlsplit

import boto3
import brotli
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from pipeline.settings import SettingsError

# Where the bucket's keys come from: the environment only (fetcher.env), never the settings file.
# Names of variables, the code's own: not a setting. So are R2's region ("auto") and the files' content types (JSON, a
# card's PNG).
BUCKET_KEYS = ("FETCHER_R2_ENDPOINT", "FETCHER_R2_ACCESS_KEY_ID", "FETCHER_R2_SECRET_ACCESS_KEY", "FETCHER_R2_BUCKET")


class Refused(OSError):
    """The bucket refused, or could not be reached: no failure of this machine (a full disk is a plain OSError)."""


class Folder:
    def __init__(self, root):
        self.root = Path(root)

    def write(self, path, data):
        """The bytes at the path, whole or not at all: written beside it, then moved into place."""
        place = self.root / path
        place.parent.mkdir(parents=True, exist_ok=True)
        beside = place.with_name(place.name + ".writing")
        beside.write_bytes(data)
        os.replace(beside, place)

    def delete(self, path):
        (self.root / path).unlink(missing_ok=True)

    def form(self, path):
        """How the path is stored beside its bytes, hashed with them: a folder stores the bytes alone."""
        return ""


class Bucket:
    """The site's bucket through its S3 API (R2); the page reads the same paths through the bucket's own domain. Every
    object carries the type and the short cache the page relies on (it checks status.json every 30 s); one ending in
    "/" stores so every file under it (the day files, 12-14)."""

    def __init__(self, client, name, brotli_paths, brotli_quality, cache_seconds):
        self.client, self.name = client, name
        self.brotli_paths, self.quality, self.cache = set(brotli_paths), brotli_quality, cache_seconds
        self.brotli_folders = tuple(path for path in brotli_paths if path.endswith("/"))

    def packed(self, path):
        return path in self.brotli_paths or path.startswith(self.brotli_folders)

    def write(self, path, data):
        # A card (`og/<lang>/<slug>.png`) is a picture, stored as it is: `brotli_paths` holds the Board's .json files
        # only (the settings refuse any other).
        packed = {"Body": brotli.compress(data, quality=self.quality), "ContentEncoding": "br"} \
            if self.packed(path) else {"Body": data}
        self.ask("put", path, self.client.put_object,
                 ContentType="image/png" if path.endswith(".png") else "application/json; charset=utf-8",
                 CacheControl=f"public, max-age={self.cache}", **packed)

    def delete(self, path):
        self.ask("delete", path, self.client.delete_object)

    def form(self, path):
        if path.endswith(".png"):
            return f"png {self.cache}"
        return f"br {self.cache}" if self.packed(path) else f"plain {self.cache}"

    def ask(self, what, path, call, **more):
        try:
            call(Bucket=self.name, Key=path, **more)
        except ClientError as error:  # the code only: the message and the endpoint may name the account
            raise Refused(f"the bucket refused to {what} {path}: {error.response['Error'].get('Code')}") from None
        except BotoCoreError as error:
            raise Refused(f"the bucket could not be reached to {what} {path}: {type(error).__name__}") from None


def bucket(settings, environ):
    """The site's bucket while `bucket` is switched on, else None (the service then publishes nothing). Switched on,
    every key must be set: refused at start, naming the missing ones and never a value, so a lost env file never
    leaves the site stale while the Publisher writes a folder."""
    if not settings.bucket:
        return None
    missing = [name for name in BUCKET_KEYS if not environ.get(name, "").strip()]
    if missing:
        raise SettingsError(f"bucket = true: {', '.join(missing)} missing")
    endpoint, key_id, secret, name = (environ[name].strip() for name in BUCKET_KEYS)
    # Never the value in a refusal (botocore's own names it): a space or a control character, a scheme other than http
    # or https, or a path.
    odd = [key for key, value in zip(BUCKET_KEYS, (endpoint, key_id, secret, name))
           if not value.isprintable() or " " in value]
    if odd:
        raise SettingsError(f"bucket = true: {', '.join(odd)} holds a space or a control character")
    try:  # urlsplit and the port raise ValueError naming the value
        parts = urlsplit(endpoint)
        bare = (parts.scheme in ("http", "https") and parts.path in ("", "/") and not parts.query and not parts.fragment
                and parts.username is None and parts.password is None and (parts.port is None or parts.port > 0))
    except ValueError:
        bare = False
    if not bare:
        raise SettingsError(f"bucket = true: {BUCKET_KEYS[0]} is not an http or https address with no path, user or"
                            " password")
    deadline = settings.number("bucket_deadline_seconds")
    # Checksums only where the API requires one: over https botocore's default sends `aws-chunked` with trailers,
    # which leaves the stored encoding to R2; this way the PUT carries `br` alone.
    config = Config(connect_timeout=deadline, read_timeout=deadline,
                    retries={"mode": "standard", "total_max_attempts": settings.number("bucket_tries")},
                    request_checksum_calculation="when_required", response_checksum_validation="when_required")
    try:
        client = boto3.client("s3", endpoint_url=endpoint, aws_access_key_id=key_id, aws_secret_access_key=secret,
                              region_name="auto", config=config)
    except ValueError:  # botocore's own names the value
        raise SettingsError(f"bucket = true: {BUCKET_KEYS[0]} is not an address the client takes") from None
    return Bucket(client, name, settings.brotli_paths, settings.number("brotli_quality"),
                  settings.number("cache_seconds"))
