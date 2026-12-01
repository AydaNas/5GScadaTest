# 5GScadaTest

Security testbed for **SCADA traffic over a 5G network**, built during my research internship at **LIG (Laboratoire d'Informatique de Grenoble)**.

It simulates a power-grid control link using the **IEC 60870-5-104** protocol between a control centre (MTU) and a substation (RTU) connected through an emulated 5G network, then shows how an on-path attacker can **inject forged commands**, and how **HMAC message signing** blocks the attack.

## 🧪 Scenarios

| Scenario | RTU mode | Result |
|---|---|---|
| A: no authentication | `rtu_substation.py` | The attacker's injected frame is accepted |
| B: message integrity | `rtu_substation.py --secure` | The injected frame is rejected (no valid HMAC signature) |

A benchmark (`mtu_benchmarker.py`) measures the latency cost of enabling integrity protection.

## 🏗️ Architecture

```
 mtu_server namespace         br-5g bridge           ue_rtu namespace
 ┌──────────────┐                 │                 ┌──────────────────┐
 │ MTU (control │ 10.45.0.1 ──────┼────── 10.45.0.2 │ RTU (substation) │
 │ centre)      │                 │                 │                  │
 └──────────────┘                 │                 └──────────────────┘
                          attacker namespace
                          (sniffs + injects with Scapy)
```

- Network isolation with **Linux network namespaces**, veth pairs and a bridge (`setup_network.sh`)
- 5G core built from **Open5GS** in a **Docker** container (`Dockerfile`, `docker-compose.yml`)

## 📁 Files

| File | Role |
|---|---|
| `setup_network.sh` | Creates the namespaces, veth pairs and bridge |
| `mtu.py` | Control centre: sends IEC 104 commands |
| `rtu.py`, `rtu_substation.py` | Substation simulator (optionally verifies HMAC signatures) |
| `attacker.py` | Passive sniffing of the TCP session, then forged frame injection |
| `mtu_benchmarker.py` | Latency measurement with integrity on/off |
| `Dockerfile`, `docker-compose.yml` | Open5GS 5G core container |

## 🚀 Running

Requires Linux, root access, Python 3 and Scapy (`pip install scapy`).

```bash
sudo bash setup_network.sh                                     # once after each reboot

# terminal 1: substation (add --secure for scenario B)
sudo ip netns exec ue_rtu python3 rtu_substation.py

# terminal 2: control centre
sudo ip netns exec mtu_server python3 mtu.py

# terminal 3: attacker
sudo ip netns exec attacker python3 attacker.py
```

## 🛠️ Tech stack

Python · Scapy · IEC 60870-5-104 · HMAC-SHA256 · Linux network namespaces · Docker · Open5GS

> ⚠️ For research and education only. Run it in an isolated lab environment.
