# Lab 5 · Public-Key Cryptography and PKI

- `public_key/`: RSA (task 2.1), ElGamal (task 2.2) and the Diffie-Hellman exchange for AES-256 (task 3), with m = "Rusnac Nichita" and 2048-bit numbers. All values in full are in `public_key/results/`.
- `pki/`: an internal CA with OpenSSL (RSA-4096 root, 3650 days; RSA-2048 users, 365 days), issuing, revoking, signing and verifying.

The report is in [REPORT.md](REPORT.md). Python 3, standard library only; part 2 needs OpenSSL 3+.

```
cd public_key && python3 main.py
cd pki && python3 main.py
python3 -m unittest discover tests -v    # in either folder
./scripts/take_screenshots.sh            # in either folder (macOS, Terminal.app)
```
