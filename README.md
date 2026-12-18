# Seven Deadly Sins: Origin DPS Meter | SDS Meter

A real-time damage meter overlay for **Seven Deadly Sins: Origin** on Windows.
See how much damage everyone in your party deals, with a full breakdown per
hero and per skill, plus live enemy HP bars.

**THIS APP WILL STOP RECEIVING UPDATES ONCE OFFICIAL DPS METER IS RELEASED IN THE GAME**

UPDATE: I underestimated you guys knowledge, I tried to bluff about the wall of shame but it didn't work lol,
they found out quickly there's no way to update older version with a new feature like that + people already decompiled my code
and found it sends nothing, I give up. Anyway I won't be updating this app with the features again so **STOP OPENING THREADS ASKING FOR THEM BACK**,
I had to delete over 30 threads already just for that, I'll be adding only new heroes and bugfixes. If you want
those features back make your own version. **NETMARBLE PLEASE RELEASE THIS OFFICIALLY YOU PROMISED MONTHS AGO**

I noticed there is people fighting over this claiming to be a cheat, the software is passive and only shows data,
it doesn't touch the game files, only reads the packages. It doesn't send anything to the server or hijack any session,
it's just reading the communication between 2 points and bringing information that Netmarble itself said they would implement already.

Anyway, to avoid problems, all buff/debuff tracking features and patreon will be removed, leaving this as a damage tracking tool only.

<p align="center">
<a href="../../releases"><img src="https://img.shields.io/badge/Download-latest-4cc38a?style=for-the-badge&logo=windows&logoColor=white" alt="Download"></a>
<a href="#features"><img src="https://img.shields.io/badge/Features-2b303b?style=for-the-badge" alt="Features"></a>
<a href="#screenshots"><img src="https://img.shields.io/badge/Screenshots-2b303b?style=for-the-badge" alt="Screenshots"></a>
<a href="#installation"><img src="https://img.shields.io/badge/How%20to%20install-2b303b?style=for-the-badge" alt="How to install"></a>
<a href="#how-to-use"><img src="https://img.shields.io/badge/How%20to%20use-2b303b?style=for-the-badge" alt="How to use"></a>
<br>
<a href="#hotkey"><img src="https://img.shields.io/badge/Hotkey-2b303b?style=for-the-badge" alt="Hotkey"></a>
<a href="#windows"><img src="https://img.shields.io/badge/Windows-2b303b?style=for-the-badge" alt="Windows"></a>
<a href="#settings"><img src="https://img.shields.io/badge/Settings-2b303b?style=for-the-badge" alt="Settings"></a>
<a href="#faq"><img src="https://img.shields.io/badge/FAQ-2b303b?style=for-the-badge" alt="FAQ"></a>
<a href="#contact"><img src="https://img.shields.io/badge/Contact-2b303b?style=for-the-badge" alt="Contact"></a>
</p>

![SDS Meter](images/overlay.png)

> **Passive and safe by design.** SDS Meter only *reads* the game's network
> traffic. It never touches the game process: no memory reading, no injection,
> no packet changes, no automation. The overlay is an ordinary separate window
> on top of the game.

*SDS Meter is a fan-made tool and isn't affiliated with or endorsed by Netmarble.
Seven Deadly Sins: Origin and its assets belong to their respective owners. Even being a
passive overlay that doesn't touch the game, USE IT AT YOUR OWN RISK!*

---

## Features

**Party damage, live**
- One row per player, ranked by damage, with their total and their share of the
  party's damage. The top 3 get gold, silver and bronze badges.
- You are **Me** (orange bar). In dungeons and raids teammates are shown by their
  character name (⚙️ → Display → **Player names**), otherwise as **Player 2**,
  **Player 3**, … keeping their number when the ranking changes.
- The fight timer runs from the first to the last hit (heals don't stretch it).
- After **60 seconds** in which your party deals and takes no damage, the meter
  clears itself. Reset it by hand any time, or change the 60 s in the settings
  (0 = off).
- **Boss mode:** when a boss dies, the fight ends there and the timer stops. The
  next fight starts with your party's next hit.

**Damage per hero**
- Click a player to open their breakdown: their damage, their share of the
  party's damage, and how much each of their heroes did, with portraits.
- Yours opens by itself when a fight starts (you can turn that off).

**Made to sit over the game**
- **Locked** mode is click-through and never takes focus from the game.
- One hotkey, **Ctrl+Shift+M** (lock / unlock), that works while the game has focus.
- **Resizable windows:** drag a window's corner; text and icons shrink with it
  when it gets narrow.
- Adjustable opacity, icon size and text size (mini → giant), exact or short
  numbers (4,820,000 or 4.82M).
- English, Português, Français and Deutsch.
- A short tutorial on the first start (open it again any time with **?**).
- Tells you when a new version is out and can install it for you.

---

## Screenshots

<table>
<tr>
<td align="center" valign="top"><img src="images/overlay.png" width="340" alt="Damage list"><br><sub><b>Damage list:</b> everyone in your party, ranked</sub></td>
<td align="center" valign="top"><img src="images/breakdown.png" width="340" alt="Damage breakdown"><br><sub><b>Breakdown:</b> damage per hero</sub></td>
</tr>
</table>

---

## Requirements

- Windows 10 or 11
- **[Npcap](https://npcap.com/#download)**, the free capture driver Wireshark
  uses. If Wireshark is already installed, you already have it.
- The game in **windowed** or **borderless** mode (an overlay can't be drawn over
  exclusive fullscreen)

---

## Installation

1. **Install Npcap** from [npcap.com](https://npcap.com/#download) and keep the
   default options.
   - Leave *"Restrict Npcap driver's access to Administrators only"*
     **unchecked**. If you tick it, you have to run SDS Meter as administrator.
2. **Download** the latest `sds_meter.exe` from the [Releases](../../releases) page.
3. **Run** `sds_meter.exe`. No installer, nothing else to set up.
   - Windows SmartScreen may warn about an unknown publisher, because the exe
     isn't code-signed. Click **More info → Run anyway**.
4. **Start the game** (windowed or borderless) and get into a fight.

If Npcap is missing, SDS Meter tells you and offers to open the download page.

---

## How to use

1. Start SDS Meter, before or after the game.
2. The overlay shows **"Waiting for combat"** until damage happens. Hit
   something and the players appear.
3. Drag the title bar to move the overlay, and a window's corner (◢) to resize
   it (double-click the corner for its own size). Then **lock**
   (**Ctrl+Shift+M**) so clicks go through to the game. Positions and sizes are
   saved.
4. Click a player (unlocked) for their breakdown; its **< >** buttons go
   through the players.
5. Press the reset button to reset between fights, or set an automatic reset in
   **⚙️**.

### How it works

The game client and server talk over the network, and the server tells your
client about every hit: who dealt it, to whom, with which skill, and for how
much. SDS Meter listens to that traffic through Npcap, decrypts the game's
messages, and adds the hits up per player and hero. Your own character
is recognised from the stat sheets the server sends only to you, so teammates
playing the same heroes are never mistaken for you.

The decryption key is learned from the traffic itself and saved, so the meter
works straight away the next time; if a game update changes it, it is learned
again automatically.
Hits seen before the key is known are kept and counted once it is.

---

## Hotkey

**Ctrl+Shift+M** locks / unlocks the overlay (locked = click-through). It works
everywhere, also while the game has focus, and it's always shown under the
meter (a small gold strip while locked, the UNLOCKED banner while unlocked). Everything else is a click while the overlay is unlocked: a
click on a player opens their breakdown.

---



## Settings

Open them with **⚙️** in the title bar. Every change
applies immediately and is saved.

- **Display:** language, icon size, text size, exact numbers, player names, opacity.
- **General:** **boss mode**, start locked, **auto reset after N seconds idle**
  (60 by default), reset window positions.
- **Network adapter:** **All adapters (automatic)** by default. If you use a VPN
  or several network adapters and nothing shows up, pick the adapter you play on.
  A ● marks the one the game's traffic is coming in on.

The breakdown has its own options under the **wrench** (🔧) in its title: open
yours when a fight starts, and the maximum number of rows.

---

## FAQ

**The meter says "Waiting for game traffic" and nothing appears.**
> Make sure the game is running and you're in a fight. In **⚙️ → Network
> adapter**, try picking the adapter you play on (VPNs like Radmin, Hamachi or
> ExitLag can get in the way). If you installed Npcap admin-only, run SDS Meter as
> administrator.

**I can't see the overlay over the game.**
> Set the game to **windowed** or **borderless** mode.

**My antivirus or SmartScreen flags the exe.**
> SDS Meter isn't code-signed (signing code is too expensive for a tool that will
> only last until Netmarble releases the official one) and reads network traffic, which some antivirus
> programs treat as suspicious. It only listens for the game's traffic.

**Does SDS Meter send any data?**
> Yes, it asks GitHub if there is a new version. Nothing is ever sent to the game.

**Can I get banned for this?**
> SDS Meter is passive: it doesn't touch the game's memory, files or traffic, and
> it doesn't automate anything. Still, it's a third-party tool, so use it at your
> own discretion.

**A hero has no portrait or a wrong name.**
> New heroes can show up like that until an update adds them. Their damage is
> counted either way.

---

## Contact

Bug reports and suggestions: [GitHub Issues](../../issues)

*SDS Meter is a fan-made tool and isn't affiliated with or endorsed by Netmarble.
Seven Deadly Sins: Origin and its assets belong to their respective owners.*
