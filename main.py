"""
Filename    : main.py
Project     : Discord Link Blocker
Description : Main module for Discord Link Blocker.
"""

import asyncio
import datetime
import io
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
import discord
from dotenv import load_dotenv

import UrlScan
import detection
from config import ConfigError, load_config

load_dotenv()

try:
    CONFIG = load_config()
except ConfigError as config_error:
    sys.exit(f"Erreur dans config.toml : {config_error}")

BLACKLIST = detection.compile_blacklist(CONFIG.blacklisted_domains)

LOG_CHANNEL_NAME = "adprotect-logs"
# The second name comes from previous versions, an existing channel is reused
SUSPICION_CHANNEL_NAMES = ("adprotect-caught", "adprotect-catched")
SUSPICION_ROLE_NAME = "Suspicion"

APPROVE = "✅"
KICK = "🚪"
REJECT = "❌"

MAX_MESSAGE_LENGTH = 2000
MAX_CARD_CHANNELS = 30  # above that, a card could exceed the maximum size of an embed
MAX_EMBED_DESCRIPTION = 4096
MAX_UPLOAD_BYTES = 24 * 1024 * 1024  # Discord rejects requests over 25 MiB in total

REQUIRED_PERMISSIONS = {
    "manage_roles": "Gérer les rôles",
    "manage_channels": "Gérer les salons",
    "manage_messages": "Gérer les messages",
    "kick_members": "Expulser des membres",
    "ban_members": "Bannir des membres",
    "view_channel": "Voir les salons",
    "send_messages": "Envoyer des messages",
    "embed_links": "Intégrer des liens",
    "attach_files": "Joindre des fichiers",
    "add_reactions": "Ajouter des réactions",
    "read_message_history": "Voir l'historique des messages",
}

# "Message Content" and "Server Members" must be enabled in the Discord Developer Portal
intents = discord.Intents.default()
intents.message_content = True
intents.members = True

# The bot pings nobody by default, otherwise republishing an @everyone would notify the whole server
client = discord.Client(intents=intents, allowed_mentions=discord.AllowedMentions.none())

# Channels and role used by the bot on a server
@dataclass
class GuildSetup:

    log_channel: discord.TextChannel
    suspicion_role: discord.Role
    suspicion_channel: discord.TextChannel

guild_setups = {}  # {guild_id: GuildSetup}
recent_messages = detection.RecentMessages(CONFIG.duplicate_window_seconds)

# Open cards, used to group a burst of identical messages on a single card
open_cards = {}  # {(guild_id, author_id): {signature: discord.Message}}
author_locks = defaultdict(asyncio.Lock)  # {(guild_id, author_id): Lock}

# Authors being isolated, until Discord confirms that the role was added
isolating = set()  # {(guild_id, author_id)}

# --- Logs ---------------------------------------------------------------------
# Prints a log in the terminal
def send_log_in_terminal(content: str):
    print(f"[LOG {datetime.datetime.now():%H:%M:%S}] => {content}", flush=True)

# Sends a log to the log channel, a failure never interrupts the moderation
async def send_log_in_log_channel(title: str, value: str, channel: discord.TextChannel):
    embed = discord.Embed(title="**📰 __AdProtect log__**", colour=0xFFFF00)
    embed.add_field(name=title, value=shorten(value, 1024))
    embed.set_footer(text=f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
    try:
        await channel.send(embed=embed)
    except discord.HTTPException as error:
        send_log_in_terminal(f"Log non envoyé dans #{channel.name} ({error}) : {title} | {value}")


# Cuts a text that is too long for Discord
def shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"

# --- Moderation cards ---------------------------------------------------------
# Bot message holding all it takes to republish, so a decision is still possible after a restart
@dataclass
class Card:
    author_id: int
    content: str
    channel_ids: list
    attachments: list

FIELD_AUTHOR = "Auteur"
FIELD_REASON = "Raison"
FIELD_CHANNELS = "Salon(s) d'origine"
FIELD_MISSING = "Fichiers non conservés"

# Displays a text without clickable links
def to_code_block(content: str) -> str:
    return "```\n" + content.replace("```", "``\u200b`") + "\n```"

# Reverses to_code_block()
def from_code_block(block: str) -> str:
    match = re.fullmatch(r"```\n(.*)\n```", block or "", re.DOTALL)
    return match.group(1).replace("``\u200b`", "```") if match else ""

# Channel mentions, limited to the size of an embed field
def format_channels(channel_ids) -> str:
    mentions = [f"<#{channel_id}>" for channel_id in dict.fromkeys(channel_ids)]
    return " ".join(mentions[:MAX_CARD_CHANNELS])

# Builds the card of a suspicious message
def build_card_embed(
    message: discord.Message, reason: str, channel_ids, missing_files
) -> discord.Embed:
    author = message.author
    description = to_code_block(message.content) if message.content else "*(message sans texte)*"
    if len(description) > MAX_EMBED_DESCRIPTION:
        description = to_code_block(shorten(message.content, 3000))
    embed = discord.Embed(
        title="Message en attente de vérification",
        description=description,
        colour=0xFF8800,
    )
    created_at = discord.utils.format_dt(author.created_at, "R")
    identity = f"<@{author.id}> ({author.name})\nCompte créé {created_at}"
    if author.joined_at:
        identity += f"\nArrivé sur le serveur {discord.utils.format_dt(author.joined_at, 'R')}"
    embed.add_field(name=FIELD_AUTHOR, value=identity, inline=False)
    embed.add_field(name=FIELD_REASON, value=shorten(reason, 400), inline=False)
    embed.add_field(name=FIELD_CHANNELS, value=format_channels(channel_ids), inline=False)
    if missing_files:
        embed.add_field(
            name=FIELD_MISSING, value=shorten(", ".join(missing_files), 300), inline=False
        )
    embed.set_footer(
        text=f"{APPROVE} autoriser et republier   {KICK} expulser (compte piraté)   {REJECT} bannir"
    )
    return embed

# Reads a card back, returns None if the message is not a card
def read_card(message: discord.Message):
    if message.author.id != client.user.id or not message.embeds:
        return None
    embed = message.embeds[0]
    fields = {field.name: field.value for field in embed.fields}
    author = re.match(r"<@(\d+)>", fields.get(FIELD_AUTHOR, ""))
    if author is None:
        return None
    return Card(
        author_id=int(author.group(1)),
        content=from_code_block(embed.description),
        channel_ids=[
            int(channel_id)
            for channel_id in re.findall(r"<#(\d+)>", fields.get(FIELD_CHANNELS, ""))
        ],
        attachments=message.attachments,
    )

# Cards of a member that are still open
async def find_cards(setup: GuildSetup, author_id: int) -> list:
    cards = []
    async for message in setup.suspicion_channel.history(limit=200):
        card = read_card(message)
        if card and card.author_id == author_id:
            cards.append(message)
    return cards

# --- Quarantine ---------------------------------------------------------------
# Downloads files, returns ([(name, data, spoiler)], [names of skipped files])
async def read_attachments(attachments, size_limit: int) -> tuple:
    files, missing, total = [], [], 0
    for attachment in attachments:
        if attachment.size > size_limit or total + attachment.size > MAX_UPLOAD_BYTES:
            missing.append(attachment.filename)
            continue
        try:
            data = await attachment.read()
        except discord.HTTPException:
            missing.append(attachment.filename)
            continue
        total += len(data)
        files.append((attachment.filename, data, attachment.is_spoiler()))
    return files, missing

# A discord.File can only be sent once, so new ones are needed for each message
def to_discord_files(files) -> list:
    return [
        discord.File(io.BytesIO(data), filename=name, spoiler=spoiler)
        for name, data, spoiler in files
    ]

# Deletes a message, returns False if the bot is not allowed to
async def delete_message(guild: discord.Guild, channel_id: int, message_id: int) -> bool:
    channel = guild.get_channel_or_thread(channel_id)
    if channel is None:
        return True
    try:
        await channel.get_partial_message(message_id).delete()
    except discord.NotFound:
        pass  # already deleted
    except discord.HTTPException as error:
        send_log_in_terminal(f"Suppression impossible dans #{channel.name} : {error}")
        return False
    return True

# Deletes a message and its recent copies, returns ([channel IDs], everything deleted or not)
async def delete_with_copies(message: discord.Message) -> tuple:
    copies = recent_messages.copies_of(message)
    recent_messages.forget((message.guild.id, message.author.id))
    channel_ids, deleted = [], True
    for channel_id, message_id in [(message.channel.id, message.id)] + [
        (copy.channel_id, copy.message_id) for copy in copies
    ]:
        deleted = await delete_message(message.guild, channel_id, message_id) and deleted
        channel_ids.append(channel_id)
    return channel_ids, deleted

# Puts a member in quarantine
async def add_suspicion_role(author: discord.Member, role: discord.Role):
    if role in author.roles:
        return
    try:
        await author.add_roles(role, reason="AdProtect : message suspect")
    except discord.HTTPException as error:
        send_log_in_terminal(f"Rôle {SUSPICION_ROLE_NAME} non attribué à {author} : {error}")

# Isolates the author, deletes the message and opens a card (or completes an identical one)
async def quarantine(message: discord.Message, reason: str):
    author = message.author
    setup = guild_setups[message.guild.id]
    key = (message.guild.id, author.id)
    signature = detection.signature(message)
    # Before the first await, so that the author's next messages are caught immediately
    isolating.add(key)
    try:
        async with author_locks[key]:
            cards = open_cards.setdefault(key, {})
            await add_suspicion_role(author, setup.suspicion_role)

            if signature in cards:
                channel_ids, _ = await delete_with_copies(message)
                await add_channels_to_card(cards, signature, channel_ids)
                return

            # Files must be read before the message is deleted
            files, missing_files = await read_attachments(
                message.attachments, message.guild.filesize_limit
            )
            channel_ids, deleted = await delete_with_copies(message)
            if not deleted:
                reason += "\n⚠ Suppression impossible : vérifier les permissions du bot"
            embed = build_card_embed(message, reason, channel_ids, missing_files)
            try:
                cards[signature] = await send_card(setup, author, embed, files)
            except discord.HTTPException as error:
                send_log_in_terminal(
                    f"Fiche non envoyée pour {author} ({error}). Message : {message.content!r}"
                )
    finally:
        isolating.discard(key)

    await send_log_in_log_channel(
        title="🚨 Message suspect",
        value=f"**Auteur :** <@{author.id}>\n**Salon :** <#{message.channel.id}>\n"
        f"**Raison :** {reason}\n"
        f"{to_code_block(shorten(message.content, 400)) if message.content else ''}",
        channel=setup.log_channel,
    )
    send_log_in_terminal(f"Message suspect de {author} dans #{message.channel} : {reason}")

# Posts a card and its reactions
async def send_card(
    setup: GuildSetup, author: discord.Member, embed: discord.Embed, files
) -> discord.Message:
    options = {
        "content": f"🛡️ <@{author.id}>, votre message a été retiré et vos accès sont suspendus "
        "le temps qu'un **administrateur** le vérifie.",
        "embed": embed,
        "allowed_mentions": discord.AllowedMentions(users=[author]),
    }
    try:
        card = await setup.suspicion_channel.send(files=to_discord_files(files), **options)
    except discord.HTTPException as error:
        if not files:
            raise
        send_log_in_terminal(f"Aperçu des fichiers impossible : {error}")
        embed.add_field(
            name=FIELD_MISSING, value=shorten(", ".join(name for name, _, _ in files), 300)
        )
        card = await setup.suspicion_channel.send(**options)
    try:
        for emoji in (APPROVE, KICK, REJECT):
            await card.add_reaction(emoji)
    except discord.HTTPException as error:
        send_log_in_terminal(f"Réactions non ajoutées, à mettre à la main : {error}")
    return card

# Adds original channels to an existing card
async def add_channels_to_card(cards: dict, signature: tuple, channel_ids: list):
    message = cards[signature]
    embed = message.embeds[0]
    for index, field in enumerate(embed.fields):
        if field.name == FIELD_CHANNELS:
            known = [int(channel_id) for channel_id in re.findall(r"<#(\d+)>", field.value)]
            if set(channel_ids) <= set(known):
                return
            embed.set_field_at(
                index, name=FIELD_CHANNELS, value=format_channels(known + channel_ids), inline=False
            )
    try:
        cards[signature] = await message.edit(embed=embed)
    except discord.HTTPException as error:
        send_log_in_terminal(f"Fiche non mise à jour : {error}")

# --- Moderator decisions ------------------------------------------------------
# A deleted card must no longer be used to group messages
def forget_card(message_id: int):
    for cards in open_cards.values():
        for signature in [key for key, card in cards.items() if card.id == message_id]:
            del cards[signature]

# Deletes a card once it has been handled
async def close_card(message: discord.Message):
    forget_card(message.id)
    try:
        await message.delete()
    except discord.NotFound:
        pass

# Sends a text, split into several messages if it is over the limit for bots
async def send_long_message(guild: discord.Guild, channel_id: int, text: str, files):
    channel = guild.get_channel_or_thread(channel_id)
    if channel is None:
        channel = await guild.fetch_channel(channel_id)  # archived thread
    while len(text) > MAX_MESSAGE_LENGTH:
        await channel.send(text[:MAX_MESSAGE_LENGTH])
        text = text[MAX_MESSAGE_LENGTH:]
    await channel.send(text, files=to_discord_files(files))

# Republishes a card in its original channels, returns (report, True if worth retrying)
async def republish(guild: discord.Guild, card: Card, moderator: discord.Member) -> tuple:
    files, missing = await read_attachments(card.attachments, guild.filesize_limit)
    header = f"-# 📨 Message de <@{card.author_id}>, validé par <@{moderator.id}>"
    text = f"{header}\n{card.content}".strip()
    done, failed, can_retry = [], [], False
    for channel_id in card.channel_ids:
        try:
            await send_long_message(guild, channel_id, text, files)
            done.append(channel_id)
        except discord.HTTPException as error:
            send_log_in_terminal(f"Republication impossible dans le salon {channel_id} : {error}")
            failed.append(channel_id)
            can_retry = can_retry or not isinstance(error, discord.NotFound)

    report = f"Message republié dans {format_channels(done)}." if done else "Message non republié."
    if failed:
        report += f"\n⚠ Échec dans {format_channels(failed)}."
    if missing:
        report += f"\n⚠ Fichiers perdus : {', '.join(missing)}."
    return report, can_retry and not done

# ✅ Republishes the message and ends the quarantine if no other card is open
async def approve(message: discord.Message, card: Card, moderator: discord.Member):
    guild, setup = moderator.guild, guild_setups[moderator.guild.id]
    author_key = (guild.id, card.author_id)
    report, can_retry = await republish(guild, card, moderator)
    if can_retry:
        await send_log_in_log_channel(
            title="⚠ Republication impossible",
            value=f"{report}\nLa fiche reste ouverte : vérifier les permissions du bot, "
            f"puis réagir à nouveau avec {APPROVE}.",
            channel=setup.log_channel,
        )
        return
    await close_card(message)

    if await find_cards(setup, card.author_id):
        report += f"\n<@{card.author_id}> reste en quarantaine : une autre fiche est en attente."
    else:
        open_cards.pop(author_key, None)
        recent_messages.forget(author_key)
        try:
            member = await guild.fetch_member(card.author_id)
            await member.remove_roles(
                setup.suspicion_role, reason=f"AdProtect : validé par {moderator}"
            )
            report += f"\n<@{card.author_id}> retrouve ses accès."
        except discord.NotFound:
            report += f"\n<@{card.author_id}> a quitté le serveur."
        except discord.HTTPException as error:
            report += f"\n⚠ Rôle {SUSPICION_ROLE_NAME} non retiré : {error}"

    await send_log_in_log_channel(
        title=f"{APPROVE} Message autorisé",
        value=f"<@{moderator.id}> a autorisé le message de <@{card.author_id}>.\n{report}",
        channel=setup.log_channel,
    )

# ❌ bans the author, 🚪 kicks them so that they can come back with an invite
async def exclude(card: Card, moderator: discord.Member, ban: bool):
    guild, setup = moderator.guild, guild_setups[moderator.guild.id]
    try:
        member = await guild.fetch_member(card.author_id)
    except discord.NotFound:
        member = None

    reason = f"AdProtect : refusé par {moderator}"
    try:
        if member:
            check_can_exclude(member, ban)
            await notify_exclusion(member, ban)
        if ban:
            await guild.ban(discord.Object(card.author_id), reason=reason)
        elif member:
            await guild.kick(member, reason=reason)
    except (ExclusionError, discord.HTTPException) as error:
        await send_log_in_log_channel(
            title="⚠ Bannissement impossible" if ban else "⚠ Expulsion impossible",
            value=f"<@{card.author_id}> est toujours sur le serveur : {error}\n"
            "La fiche reste ouverte.",
            channel=setup.log_channel,
        )
        return

    if ban:
        outcome = "est banni"
    else:
        outcome = "est expulsé" if member else "était déjà parti"
    author_key = (guild.id, card.author_id)
    for message in await find_cards(setup, card.author_id):
        await close_card(message)
    open_cards.pop(author_key, None)
    recent_messages.forget(author_key)
    await send_log_in_log_channel(
        title=f"{REJECT} Membre banni" if ban else f"{KICK} Membre expulsé",
        value=f"<@{moderator.id}> a refusé le message de <@{card.author_id}>, "
        f"qui {outcome} du serveur.",
        channel=setup.log_channel,
    )

# Raised when the bot is not allowed to exclude this member
class ExclusionError(Exception):
    pass

# Checks the bot's rights first, to avoid announcing a sanction that would then fail
def check_can_exclude(member: discord.Member, ban: bool):
    bot = member.guild.me
    if member.id == member.guild.owner_id or member.top_role >= bot.top_role:
        raise ExclusionError("son rôle le plus haut est au-dessus de celui du bot.")
    permission = "ban_members" if ban else "kick_members"
    if not getattr(bot.guild_permissions, permission):
        raise ExclusionError(
            f"le bot n'a pas la permission « {REQUIRED_PERMISSIONS[permission]} »."
        )

# Warns the member beforehand, because the bot cannot message them once they are gone
async def notify_exclusion(member: discord.Member, ban: bool):
    if ban:
        text = (
            f"**Vous avez été banni du serveur {member.guild.name} : publication d'un message "
            "publicitaire ou malveillant.**"
        )
    else:
        text = (
            f"**Vous avez été expulsé du serveur {member.guild.name} : votre compte a publié un "
            "message malveillant et semble piraté.**\n"
            "Changez votre mot de passe, activez la double authentification et retirez les "
            "applications autorisées que vous ne reconnaissez pas. Vous pourrez ensuite revenir "
            "avec une invitation."
        )
    try:
        await member.send(text)
    except discord.HTTPException:
        pass  # private messages are closed

# --- Server setup -------------------------------------------------------------
# Returns the first existing channel among these names, or creates the first one
async def get_or_create_channel(
    guild: discord.Guild, names: tuple, overwrites: dict, position: int
) -> discord.TextChannel:
    for name in names:
        channel = discord.utils.get(guild.text_channels, name=name)
        if channel:
            return channel
    # Without this exception, the bot could not see the channel it has just created
    bot_access = discord.PermissionOverwrite(view_channel=True, send_messages=True)
    send_log_in_terminal(f"[{guild}] Création du salon #{names[0]}")
    return await guild.create_text_channel(
        names[0], overwrites={**overwrites, guild.me: bot_access}, position=position
    )

# Sets up the channels, the role and the permissions
async def init_guild(guild: discord.Guild):
    hidden = discord.PermissionOverwrite(view_channel=False)
    log_channel = await get_or_create_channel(
        guild, (LOG_CHANNEL_NAME,), {guild.default_role: hidden}, 0
    )

    suspicion_role = discord.utils.get(guild.roles, name=SUSPICION_ROLE_NAME)
    if suspicion_role is None:
        send_log_in_terminal(f"[{guild}] Création du rôle {SUSPICION_ROLE_NAME}")
        suspicion_role = await guild.create_role(name=SUSPICION_ROLE_NAME)

    suspicion_channel = await get_or_create_channel(
        guild,
        SUSPICION_CHANNEL_NAMES,
        {
            guild.default_role: discord.PermissionOverwrite(
                view_channel=False, send_messages=False
            ),
            suspicion_role: discord.PermissionOverwrite(view_channel=True),
        },
        log_channel.position + 1,
    )
    guild_setups[guild.id] = GuildSetup(log_channel, suspicion_role, suspicion_channel)

    for channel in guild.channels:
        if channel in (log_channel, suspicion_channel):
            continue
        if channel.overwrites_for(suspicion_role).view_channel is not False:
            try:
                await channel.set_permissions(suspicion_role, view_channel=False)
            except discord.HTTPException as error:
                send_log_in_terminal(f"[{guild}] #{channel} reste visible en quarantaine : {error}")

    exempt = detection.whitelisted_roles(guild.roles, CONFIG.whitelist_roles)
    status = "AdProtect est actif.\n**Rôles exemptés :** " + (
        ", ".join(f"<@&{role.id}>" for role in exempt)
        or "aucun rôle de la whitelist sur ce serveur"
    )
    missing = [
        label
        for name, label in REQUIRED_PERMISSIONS.items()
        if not getattr(guild.me.guild_permissions, name)
    ]
    if missing:
        status += f"\n⚠ **Permissions manquantes :** {', '.join(missing)}"
    #await send_log_in_log_channel("📡 Connexion", status, log_channel)
    send_log_in_terminal(
        f"Serveur '{guild}' (id: {guild.id}) prêt. "
        f"Rôles exemptés : {[role.name for role in exempt]}. "
        f"Permissions manquantes : {missing}"
    )

# A misconfigured server must not prevent the others from being protected
async def try_init_guild(guild: discord.Guild):
    try:
        await init_guild(guild)
    except discord.HTTPException as error:
        send_log_in_terminal(f"Serveur '{guild}' (id: {guild.id}) non initialisé : {error}")

# --- Discord events -----------------------------------------------------------
# The bot is connected
@client.event
async def on_ready():
    send_log_in_terminal(f"AdProtect connecté sur {len(client.guilds)} serveur(s)")
    for guild in client.guilds:
        await try_init_guild(guild)
    send_log_in_terminal("Initialisation terminée")

# The bot joins a new server
@client.event
async def on_guild_join(guild: discord.Guild):
    await try_init_guild(guild)

# Reason to block this message or None, cheapest rules first
async def find_reason(message: discord.Message):
    if detection.has_mass_mention(message):
        return "Mention @everyone ou @here"
    if CONFIG.block_role_mentions and message.role_mentions:
        return "Mention de rôle"
    images = detection.count_images(message.attachments)
    if images in CONFIG.suspicious_image_counts:
        return f"Envoi de {images} images dans un même message"
    if BLACKLIST.search(message.content):
        return "Lien d'invitation ou publicitaire"
    return await find_link_reason(message)

# Checks all the links of a message
async def find_link_reason(message: discord.Message):
    links = []
    for url in detection.extract_urls(message.content):
        channel_link = detection.DISCORD_CHANNEL_URL.match(url)
        if channel_link is None:
            links.append(url)
        elif channel_link.group(1) != str(message.guild.id):
            return "Lien vers un salon d'un autre serveur"
    if not links:
        return None

    is_copy = bool(recent_messages.copies_of(message))
    recent_messages.add(message)
    if is_copy:
        return "Même lien publié plusieurs fois"

    report = []
    for url in links:
        result = await UrlScan.scan_url(url, CONFIG.malicious_threshold)
        if result.verdict is UrlScan.Verdict.MALICIOUS:
            return f"Lien malveillant : `{shorten(url, 200)}`\n{result.detail}"
        report.append(f"`{shorten(url, 200)}` : {result.verdict.value} ({result.detail})")

    await send_log_in_log_channel(
        title="🔗 Lien publié",
        value=f"<@{message.author.id}> dans {message.jump_url}\n" + "\n".join(report),
        channel=guild_setups[message.guild.id].log_channel,
    )
    return None

# Filters every message posted on a server
@client.event
async def on_message(message: discord.Message):
    if message.guild is None or message.guild.id not in guild_setups:
        return
    author = message.author
    if author.bot or message.is_system() or not isinstance(author, discord.Member):
        return
    if detection.whitelisted_roles(author.roles, CONFIG.whitelist_roles):
        return

    key = (message.guild.id, author.id)
    in_quarantine = (
        key in isolating or guild_setups[message.guild.id].suspicion_role in author.roles
    )
    if detection.signature(message) in open_cards.get(key, {}):
        reason = "Copie d'un message en attente de vérification"
    else:
        reason = await find_reason(message)
    if reason is None and in_quarantine:
        # A channel can remain visible if another role of the member explicitly gives access to it
        reason = "Message envoyé pendant la quarantaine"
    if reason:
        await quarantine(message, reason)

# Moderator decision, the raw event also works on cards older than the last restart
@client.event
async def on_raw_reaction_add(payload: discord.RawReactionActionEvent):
    setup = guild_setups.get(payload.guild_id)
    if (
        setup is None
        or payload.channel_id != setup.suspicion_channel.id
        or payload.user_id == client.user.id
    ):
        return
    try:
        message = await setup.suspicion_channel.fetch_message(payload.message_id)
        card = read_card(message)
        if card is None:
            return
        moderator, emoji = payload.member, str(payload.emoji)
        try:
            await message.remove_reaction(payload.emoji, moderator)
        except discord.Forbidden:
            pass

        if (
            emoji not in (APPROVE, KICK, REJECT)
            or moderator.bot
            or setup.suspicion_role in moderator.roles
        ):
            return
        if not moderator.guild_permissions.ban_members:
            await send_log_in_log_channel(
                title="⚠ Décision ignorée",
                value=f"<@{moderator.id}> n'a pas la permission « Bannir des membres ».",
                channel=setup.log_channel,
            )
            return

        async with author_locks[(payload.guild_id, card.author_id)]:
            # Read again, the card may have been completed or handled in the meantime
            message = await setup.suspicion_channel.fetch_message(payload.message_id)
            card = read_card(message) or card
            if emoji == APPROVE:
                await approve(message, card, moderator)
            else:
                await exclude(card, moderator, ban=emoji == REJECT)
    except discord.NotFound:
        pass  # card already handled by another moderator

# A card may have been deleted by hand
@client.event
async def on_raw_message_delete(payload: discord.RawMessageDeleteEvent):
    forget_card(payload.message_id)

# Same thing for a bulk deletion
@client.event
async def on_raw_bulk_message_delete(payload: discord.RawBulkMessageDeleteEvent):
    for message_id in payload.message_ids:
        forget_card(message_id)

# Starts the bot
def main():
    token = os.getenv("DISCORD_TOKEN")
    if not token:
        sys.exit("DISCORD_TOKEN est absent du fichier .env")
    client.run(token)

if __name__ == "__main__":
    main()