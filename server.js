require('dotenv').config();
const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Crypto Settings
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY; // Must be exactly 32 chars
const ALGORITHM = 'aes-256-cbc';

// Configure Multer to temporarily drop files in our uploads folder
const upload = multer({ dest: 'uploads/' });

// --- THE ENCRYPTION ROUTE ---
// upload.single('document') tells the server to expect a file attached to the name "document"
app.post('/api/vault/secure', upload.single('document'), (req, res) => {
    
    // 1. Check if a file was actually provided
    if (!req.file) {
        return res.status(400).json({ error: "No file detected." });
    }

    try {
        // 2. Generate a random 16-byte IV for this specific file
        const iv = crypto.randomBytes(16);

        // 3. Create the cryptographic cipher engine
        const cipher = crypto.createCipheriv(ALGORITHM, Buffer.from(ENCRYPTION_KEY), iv);

        // 4. Read the unencrypted file that Multer just saved
        const inputPath = req.file.path;
        const fileBuffer = fs.readFileSync(inputPath);

        // 5. Execute the encryption
        const encryptedData = Buffer.concat([cipher.update(fileBuffer), cipher.final()]);

        // 6. To decrypt later, we need the IV. We attach it to the very front of the file.
        const securePayload = Buffer.concat([iv, encryptedData]);

        // 7. Save the locked file into the Vault with a .enc extension
        const finalFileName = req.file.originalname + '.enc';
        const outputPath = path.join(__dirname, 'vault', finalFileName);
        fs.writeFileSync(outputPath, securePayload);

        // 8. CRITICAL: Destroy the unencrypted temporary file
        fs.unlinkSync(inputPath);

        res.status(200).json({
            message: "File successfully encrypted and locked in the vault.",
            fileName: finalFileName
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({ error: "Encryption failed." });
    }
});
// --- THE DECRYPTION ROUTE ---
app.get('/api/vault/decrypt/:fileName', (req, res) => {
    try {
        const targetFile = req.params.fileName;
        const vaultPath = path.join(__dirname, 'vault', targetFile);

        // 1. Check if the locked file actually exists
        if (!fs.existsSync(vaultPath)) {
            return res.status(404).json({ error: "File not found in vault." });
        }

        // 2. Read the locked file into memory
        const lockedBuffer = fs.readFileSync(vaultPath);

        // 3. Extract the IV (the first 16 bytes we attached earlier)
        const iv = lockedBuffer.subarray(0, 16);

        // 4. Extract the encrypted data (everything after the 16th byte)
        const encryptedData = lockedBuffer.subarray(16);

        // 5. Create the cryptographic decipher engine
        const decipher = crypto.createDecipheriv(ALGORITHM, Buffer.from(ENCRYPTION_KEY), iv);

        // 6. Execute the decryption
        const decryptedData = Buffer.concat([decipher.update(encryptedData), decipher.final()]);

        // 7. Strip the '.enc' off the name and send it back as a downloadable file
        const originalName = targetFile.replace('.enc', '');
        res.setHeader('Content-Disposition', `attachment; filename="${originalName}"`);
        res.send(decryptedData);

    } catch (error) {
        console.error(error);
        res.status(500).json({ error: "Decryption failed. The file may be corrupted or the key is wrong." });
    }
});
app.listen(PORT, () => {
    console.log(`🛡️ Classified Vault active on port ${PORT}`);
});