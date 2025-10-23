# VIP-ORAM

Repository for VIP-ORAM: a experimental implementation of an Oblivious RAM (ORAM) variant with verifiable integrity using ZK-SNARKs.

## Overview
VIP-ORAM extends the access pattern privacy of ORAM protocols, to multi-client setting with basic access control, while being maliciously secure against malicious clients by requiring a Zero-Knowledge proof of integrity.

## Requirements

- [Golang](https://go.dev)

## Quick Start

1. Clone the repository
   ```bash
   git clone git@github.com:dadantas/vip-oram
   cd vip-oram
2. Use the quickstart tool to initialize the database
    ```bash
    go run cmd/tool/main.go -db=30 -maxClients=10
3. Copy the required files if remote
4. Initialize the server
    ```bash
    go run cmd/server/main.go
5. Initialize the Owner and use CLI to grant/revoke permissions
    ```bash
    go run cmd/owner/main.go
6. Initialize a client (Ex. 1; note that 0 is the Owner)
    ```bash
    go run cmd/client/main.go -id=1
Each binary has a assortment of options, use flag -h for information

### Required Files
For:
* All:
    * oram_config.json - ORAM descriptor and public keys
    * evict.ccs - compiled ZK-SNARK circuit
* Server:
    * starter.bin - initial empty database
    * evict.vk - verification key
* Owner:
    * broadcast_system.gob - broadcast encryption keys
    * accessControl.key - Access Control Header Sym keys
    * oram.key - ElGamal private key for the ORAM
    * evict.pk - Proving Key
- Client i:
    * oram.key - ElGamal private key for the ORAM
    * access_control/access_i.gob -  Broadcast encryption private key
    * evict.pk - Proving Key


## Experiments & Benchmarks

A shell script which initializes and runs the ORAM protocol for multiple configurations is included, each run generates multiple logs. These logs can then be run through the gen_plots.py script to generate plots.


## References
- Goldreich, O., & Ostrovsky, R. (1996). Software Protection and Simulation on Oblivious RAMs.
- Emil Stefanov, Marten Van Dijk, Elaine Shi, T.-H. Hubert Chan, Christopher Fletcher, Ling
Ren, Xiangyao Yu, and Srinivas Devadas. Path ORAM: An Extremely Simple Oblivious
RAM Protocol.