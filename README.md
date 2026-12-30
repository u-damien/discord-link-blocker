# AdProtect - Discord Bot for Malicious Link Detection and Protection  

AdProtect is a Discord bot designed to protect servers from malicious links and potential phishing or advertising attacks. It scans messages in real-time to detect harmful URLs, and provides automatic response (quarantine of malicious actors, message deletions, and logging).  
Can work with multiple discord server simultaneously  

This bot performs several key actions, including:  

- **Malicious Link Detection**: Scans messages for potentially harmful URLs (e.g., phishing links, token grabbers, and blacklisted domains for discord invitations).  
- **Suspicious Activity Tracking**: When a malicious link is detected, the bot assigns a `Suspicion` role to the user, restricts their permissions, and informs admins via a dedicated channel.  
- **Admin Interaction**: Admins can react to flagged messages with ✅, 🚪 or ❌ to republishes the message and its images in the original channels, clear the suspicion and kicks the author, or ban the user, respectively.  
- **Server Setup**: Automatically sets up necessary roles (make sure to put the bot's role at the top of the discord server roles list to grant maximum privileges), channels, and permissions when the bot joins a server for the first time.  
- **Message Duplication Detection**: Prevents repeated spamming or similar malicious links (not detected by VirusTotal scans) by identifying duplicate messages across channels.  
- **Detailed Logging**: All actions (message deletions, user role assignments, and reactions) are logged in the server's log channel for full traceability.  

## What gets blocked  

| Rule | Setting in `config.toml` |
| --- | --- |
| `@everyone` and `@here`, even when the author is not allowed to ping | always on |
| Role mentions | `block_role_mentions` (off by default) |
| Messages with exactly 2 or 4 images | `suspicious_image_counts` |
| Invitation and advertising domains | `blacklisted_domains` |
| Links to a channel of another Discord server | always on |
| Links reported by VirusTotal (every link of the message is checked) | `malicious_threshold` |
| The same message with a link, posted twice in a short time | `duplicate_window_seconds` |

Members who have a role listed in `whitelist_roles` are never filtered.

## What happens to a blocked message

1. The author gets the `Suspicion` role, which hides every channel except `adprotect-caught`.
2. The message is deleted. Identical messages sent to several channels are grouped together.
3. A card is posted in `adprotect-caught` with the text, the images, the reason and the original channels.
4. A moderator reacts to the card:
   - ✅ republishes the message and its images in the original channels, without pinging anyone, and removes the `Suspicion` role.
   - 🚪 kicks the author, for the hacked account of a genuine member. They get a private message explaining how to secure their account, and can come back with an invite.
   - ❌ bans the author, for spammers and fake accounts.

Only members with the **Ban Members** permission can decide. Everything is logged in `adprotect-logs`.  
Both channels are hidden from `@everyone`: moderators without the Administrator permission need explicit access to them.

## Prerequisites

- Python 3.10+  
- Dependencies (listed below)  
- A Discord bot token (for authentication)  
- A VirusTotal API key (for malicious link scanning)  

## Installation

1. **Clone the repository**:

   ```bash
   git clone https://github.com/u-damien/discord-link-blocker.git
   cd discord-link-blocker
   ```

2. **Install dependencies**:

   Ensure you have `pip` installed and then run:  

   ```bash
   pip install -r requirements.txt
   ```

3. **Set up environment variables**:

   In `.env`, add your Discord bot token and VirusTotal API key:  

   ```env
   DISCORD_TOKEN=your_discord_bot_token
   VT_TOKEN=your_virustotal_api_key
   ```

4. **Setup configuration**:

   Modify `config.toml` to customize the bot's behavior, including whitelisted role permissions,blacklisted domains, and other settings.  

5. **Set up the bot on Discord**:

   - In the [Developer Portal](https://discord.com/developers/home), enable the **Message Content** and **Server Members** intents.  
   - Give the bot these permissions: Manage Roles, Manage Channels, Manage Messages, Kick Members, Ban Members, View Channels, Send Messages, Embed Links, Attach Files, Add Reactions, Read Message History. Missing permissions are listed in `adprotect-logs` at startup.  
   - Put the bot's role at the top of the server's role list. The bot cannot ban members whose role is above its own.  

6. **Run the bot**:

   Start the bot by running the following command:  

   ```bash
   python3 main.py
   ```

## Configuration

All settings are in `config.toml`. Restart the bot after a change.  
You can configure the bot to your specific needs by modifying the following parameters:  

- **Blacklisted URLs** (`blacklisted_domains`): The bot uses a list of predefined blacklisted keywords and domains. You can customize the list to include more domains that you want to block.  
- **Whitelisted Role** (`whitelist_roles`): You can specify roles that are allowed to bypass this mechanism. This is useful for administrators or moderators who need to share links for legitimate purposes.  
- **Suspicious Image Counts** (`suspicious_image_counts`): The bot can be configured to flag messages with a specific number of images (e.g., exactly 2 or 4 images) as suspicious.  
- **Malicious Threshold** (`malicious_threshold`): This setting determines the threshold for VirusTotal's scan results to consider a link as malicious. Adjust this value based on your server's security needs.  
- **Duplicate Window Seconds** (`duplicate_window_seconds`): This setting defines the time window in which duplicate messages are detected. Messages sent within this time frame that are identical will be flagged as duplicates.  

## Limitations

- VirusTotal only knows links that someone has already submitted. Unknown links are not blocked. They are logged as "non vérifié".  
- The free VirusTotal API allows 4 requests per minute and 500 per day. Above that, links are also logged as "non vérifié".  
- Files over 10 MB (more on boosted servers), or over 24 MB in total, are not kept for the preview and the republication. The card says which ones.  
- Edited messages and forwarded messages are not checked.  

## Contributing

Contributions are welcome! If you would like to contribute to the project, please fork the repository, make your changes, and submit a pull request. Ensure that your changes align with the project's goals and adhere to the project's coding standards.  

## License

This project is licensed under the MIT License - see the [LICENSE](https://github.com/u-damien/discord-link-blocker/blob/main/LICENSE) file for details.  

---

# Sequence Diagram representation 

```mermaid
sequenceDiagram
    participant User
    participant Bot
    participant Guild
    participant VirusTotal
    participant LogChannel
    participant SuspicionRole
    participant SuspicionChannel

    %% Bot initialization (on_ready)
    Bot->>Bot: on_ready() - Bot connected to servers
    Bot->>Guild: Initialize guild setup
    Bot->>Guild: Fetch guild details (roles, channels)
    Bot->>LogChannel: Log bot connection and initialization
    Bot->>Guild: Create suspicion role if missing
    Bot->>Guild: Create suspicion channel if missing
    Bot->>Guild: Update permissions for suspicion role
    Bot->>LogChannel: Log role/channel creation and permission update

    %% User sends a message (on_message)
    User->>Bot: Send message
    Bot->>Bot: Check if message contains blacklisted keywords
    Bot->>VirusTotal: Scan URL for malicious content
    VirusTotal->>Bot: Return scan results
    alt Malicious URL Found
        Bot->>LogChannel: Notify admins of suspicious URL catched and the suspicious sender
        Bot->>SuspicionRole: Add suspicion role to user (can't read/write anymore in all channels excepting SuspicionChannel (read-only)
        Bot->>SuspicionChannel: Notify admins about malicious URL, username and full message sent
        Bot->>LogChannel: Log suspicious URL detection and action
    else No malicious content
        Bot->>LogChannel: Notify admins about non-malicious URL
    end

    Bot->>Bot: Check if message is duplicate
    alt Duplicate Message
        Bot->>SuspicionRole: Add suspicion role to user
        Bot->>SuspicionChannel: Notify admins about duplicate message
        Bot->>LogChannel: Log duplicate message detection and action
    end

    %% Reaction handling (on_reaction_add)
    User->>Bot: Add reaction to suspicious message
    alt Reaction to Approve (✅)
        Bot->>Bot: Check if user has not suspicion role
        alt User has not suspicion role
            Bot->>SuspicionRole: Remove catched user from the quarantine (Suspicion role removed)
            Bot->>LogChannel: Log user approval (no malicious link)
        else User has suspicion role
            Bot->>Bot:Do nothing
        end
    else Reaction to Reject (❌)
        Bot->>Bot: Check if user has not suspicion role
        alt User has not suspicion role
            Bot->>User: Permanently ban the user
            Bot->>LogChannel: Notify admins of ban action
            Bot->>User: Log user ban in private message due to malicious content
        else User has suspicion role
            Bot->>Bot:Do nothing
        end
    end

    %% Bot setup when joining a new guild (on_guild_join)
    Bot->>Bot: on_guild_join() - Bot joins a new server
    Bot->>Guild: Fetch all channels and roles from guild
    Bot->>LogChannel: Log new guild joined and initialization
    Bot->>Guild: Create necessary channels (log, suspicion)
    Bot->>LogChannel: Log role/channel creation and updates
    Bot->>Guild: Update permissions for suspicion role
```
