"""
Filename    : detection.py
Project     : Discord Link Blocker
Description : Rules of detection, without any network calls.
"""

import re
import time
import unicodedata
from collections import deque
from dataclasses import dataclass

IMAGE_EXTENSIONS = (
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".bmp",
    ".tiff",
    ".svg",
    ".avif",
    ".heic",
)

MASS_MENTION = re.compile(r"(?<![\w.])@(?:everyone|here)\b(?!\.\w)")
URL = re.compile(r"(?:https?|ftp)://[^\s<>\"`\[\]|]+", re.IGNORECASE)

DISCORD_CHANNEL_URL = re.compile(
    r"https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/channels/(\d+|@me)(?:/|$)", re.IGNORECASE
)


def normalize_role_name(name: str) -> str:
    # 'Modérateur' and 'MODERATEUR' both give 'moderateur'
    decomposed = unicodedata.normalize("NFKD", name).casefold()
    return "".join(char for char in decomposed if char.isalnum())


def whitelisted_roles(roles, whitelist) -> list:
    # Roles present in the whitelist, by name or by ID.
    # The @everyone role is ignored: it would exempt the entire server.
    names = {normalize_role_name(entry) for entry in whitelist} - {""}
    ids = {entry.strip() for entry in whitelist}
    return [
        role
        for role in roles
        if not role.is_default()
        and (str(role.id) in ids or normalize_role_name(role.name) in names)
    ]


def has_mass_mention(message) -> bool:
    # @everyone or @here, whatever the ping has worked or the author doesn't have the right to use it
    return message.mention_everyone or MASS_MENTION.search(message.content) is not None


def count_images(attachments) -> int:
    # Count the number of images among the attachments
    return sum(
        1
        for attachment in attachments
        if (attachment.content_type or "").startswith("image/")
        or attachment.filename.lower().endswith(IMAGE_EXTENSIONS)
    )


def compile_blacklist(domains) -> re.Pattern:
    # Expression that recognizes these domains and their subdomains, with or without https://
    if not domains:
        return re.compile(r"(?!)")  # doesn't match anything
    choices = "|".join(re.escape(domain.strip()) for domain in domains)
    return re.compile(rf"(?<![\w.-])(?:[\w-]+\.)*(?:{choices})(?![\w-]|\.\w)", re.IGNORECASE)


def extract_urls(text: str) -> list:
    # All the addresses in the text, without duplicates and without changing the case: bit.ly/AbC and bit.ly/abc are two different links
    urls = []
    for url in URL.findall(text):
        while url:
            unbalanced = url.endswith(")") and url.count(")") > url.count("(")
            if not unbalanced and url[-1] not in ".,;:!?'*_~":
                break
            url = url[:-1]
        if "." in url and url not in urls:
            urls.append(url)
    return urls


def signature(message) -> tuple:
    # Identifies two identical messages: same text and same files
    files = sorted((attachment.filename, attachment.size) for attachment in message.attachments)
    return message.content, tuple(files)


@dataclass(frozen=True)
class SeenMessage:
    # Trace of a recent message containing a link
    seen_at: float
    author_key: tuple
    signature: tuple
    channel_id: int
    message_id: int


class RecentMessages:
    # Trace of recent messages containing a link, to identify duplicates and delete them
    def __init__(self, window_seconds: int, clock=time.monotonic):
        self._window = window_seconds
        self._clock = clock
        self._messages = deque()

    def add(self, message):
        # Save a message
        self._messages.append(
            SeenMessage(
                self._clock(),
                (message.guild.id, message.author.id),
                signature(message),
                message.channel.id,
                message.id,
            )
        )

    def copies_of(self, message) -> list:
        # Other identical messages from the same author, still in the time window
        while self._messages and self._clock() - self._messages[0].seen_at > self._window:
            self._messages.popleft()
        key, message_signature = (message.guild.id, message.author.id), signature(message)
        return [
            seen
            for seen in self._messages
            if seen.author_key == key
            and seen.signature == message_signature
            and seen.message_id != message.id
        ]

    def forget(self, author_key: tuple):
        # Forget the messages of an author
        self._messages = deque(seen for seen in self._messages if seen.author_key != author_key)