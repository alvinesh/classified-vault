# 🛡️ Classified Document Vault (AES-256)

A secure Node.js API demonstrating Data-at-Rest protection. This vault intercepts file uploads, encrypts them on the fly using military-grade AES-256-CBC encryption, and safely destroys the unencrypted original files.

## 🚀 Features
* **AES-256-CBC Encryption:** Utilizes Node's native `crypto` library for secure file locking.
* **Dynamic Initialization Vectors (IVs):** Generates a random 16-byte IV for every file to prevent cryptographic pattern recognition.
* **Digital File Shredding:** Automatically uses `fs.unlinkSync()` to destroy exposed plaintext files immediately after successful encryption.
* **Buffer Management:** Securely handles file reconstruction and IV extraction during the decryption phase.

## 🛠️ Tech Stack
* **Runtime:** Node.js
* **Framework:** Express.js
* **Middleware:** Multer (for `multipart/form-data` parsing)
* **Security:** `crypto` (Native), `dotenv` (Environment variables)

## ⚙️ How to Run Locally

1. Clone the repository:
   
```bash
   git clone [https://github.com/alvinesh/classified-vault.git](https://github.com/alvinesh/classified-vault.git)
