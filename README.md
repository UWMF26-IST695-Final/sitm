# (S)nake (I)n (T)he (M)iddle

Simple CLI tool for performing MITM attacks via ARP spoofing, using Python's Scapy library.

---

## Setup

Prerequisites: `uv` and `python>=3.14`

<a id="already-have-a-practice-copy"></a>
<details>  
<summary>Installing uv</summary>

#### `uv` for Windows:

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

#### `uv` for macOS, Linux:

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

---

</details>

- `git clone https://github.com/UWMF26-IST695-Final/sitm.git`
- `cd sitm`
  - Package contents are in `./src/sitm/`
- `uv sync` to install dependencies

## Project Documentation

### 1. Interface / Command Line Usage

Snake in the Middle (SITM) is a Python-based command-line application designed for network security testing.

The application uses the following command structure:

`uv run sitm <arguments>`

Available commands include:

- `--help`: Displays available commands and usage information.
- `--list-interfaces`: Lists available network interfaces.
- `attack`: Initiates a MITM testing session using a selected network interface and target IP address.
- `probe`: Reserved for network discovery functionality and is not currently implemented.

### 2. Functionality

SITM demonstrates Man-in-the-Middle (MITM) techniques using Address Resolution Protocol (ARP) spoofing.

The application is designed to manipulate ARP information on a local network, allowing a testing machine to impersonate a network gateway.

SITM also includes packet-sniffing functionality for examining network traffic during authorized security testing.

### 3. Implementation Details

SITM is developed in Python and uses the Scapy library for network packet operations.

The application consists of several components:

- CLI: Processes user commands and arguments.
- ARP Spoofing: Handles ARP packet manipulation.
- MITM Controller: Coordinates spoofing and packet sniffing.
- Packet Sniffing: Captures and examines network packets.
- Network Utilities: Provides gateway discovery, MAC address resolution, and IP forwarding utilities.

The application also includes cleanup functionality designed to restore ARP information when testing concludes.

Automated unit tests are included to verify command-line functionality and error handling.
