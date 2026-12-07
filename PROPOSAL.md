# Post-NP Informatic Security — Core Protocol Proposal

## 1. The Problem
Every mainstream tokenized asset network (Bitcoin, Ethereum, Solana, HTTPS, DocuSign) relies on **computational hardness** (ECDSA, Ed25519, RSA, PoW). In Impagliazzo's *Algorithmica* (`P = NP`), or under sudden quantum/AI cryptanalysis, asymmetric signatures collapse: an attacker reads a public address on-chain and forges a brand-new valid transfer without altering historical blocks. Stacking $N$ copies of the same computational lock also fails due to correlated, amortized algorithmic breaks.

## 2. Information-Theoretic Premise
Instead of fighting unbounded compute with harder math puzzles, **Sovereign Deed Core** removes computational hardness from ownership authority altogether:

| Layer | Primitive | Guarantee (Even if `P = NP`) |
| :--- | :--- | :--- |
| **Entropy** | Physical QRNG (50/50 photon beam splitter) | Intrinsically unpredictable (Bell's Theorem); no PRNG seed to invert. |
| **Confidentiality** | One-Time Pad (XOR) over per-node 100-OTP pools | Shannon perfect secrecy; compromising 1 vault leaks 0 bits of the other 4 vaults. |
| **Authentication** | Wegman–Carter Universal-Hash MAC over $\text{GF}(2^{127} - 1)$ | $2^{-127}$ online blind-guess bound; **~200ns verification** (100x–500x faster than Solana Ed25519); strict single-use burn. |
| **Custody** | 3-of-5 Shamir's Secret Sharing + Proactive Refresh | $k - 1$ shares leak 0 bits; zero-sum refresh invalidates old leaked shares. |
| **Consensus** | Open Federated IT-BFT (4-of-5 / 667-of-1,000) | Outvotes compromised minorities across heterogeneous OSes & jurisdictions. |

## 3. Practical Deployment (Zero QKD Fiber Required)
* **Inter-Node Pipes:** Custodians physically swap **\$200 10TB sealed QRNG OTP drives** (~40 billion 256B votes) once every 5–10 years, then communicate over standard TCP/IP internet.
* **Value-Proportional User Onboarding:**
  * *Everyday (Texts, \$5 Coffee):* Online over Post-Quantum TLS into **iPhone / Mac Secure Enclave** with denominated **\$10-capped tickets** (max \$200/day).
  * *High-Value Deeds (\$850k House, \$1B Wire):* One physical 6-inch NFC tap onto a **\$5 air-gapped NFC card** (1GB = 4M lifetime tickets), with **0ms instant atomic finality** by default (HFT-ready) and **opt-in 24h Time-Locks**.
  * *Lost/Stolen Card Recovery:* Hardware PIN self-wipe (5 tries) + **5 Emergency Kill-Switch OTPs** revoking a stolen card in ~200ms.
  * *Session Login Ceremony:* Burn **1 Master Identification OTP** via 4-of-5 IT-BFT to mint a fresh batch of **25 ephemeral session codes** so the user's Master Card stays offline for the rest of the session (strict `P = NP` mode delivers the batch via 5-way XOR consuming equal master pad bytes per Shannon's Theorem).
