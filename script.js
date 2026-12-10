
const imageInput = document.getElementById("imageInput");
const passwordInput = document.getElementById("passwordInput");

const encryptButton = document.getElementById("encryptButton");
const decryptButton = document.getElementById("decryptButton");
const statusMessage = document.getElementById("statusMessage");

// Display success or error messages
function showMessage(message, success) {
    statusMessage.textContent = message;
    statusMessage.style.color = success ? "#a4e9c5" : "#ff9b9b";
}

// Encrypt Image
encryptButton.addEventListener("click", async function() {
    const image = imageInput.files[0];
    const password = passwordInput.value;

    if (!image) {
        showMessage("Please select an image!", false);
        return;
    }

    if (password === "") {
        showMessage("Please enter a password!", false);
        return;
    }

    if (!image.type.startsWith("image/")) {
        showMessage("Please select an image to encrypt!", false);
        return;
    }

    try {
        showMessage("Encrypting image...", true);

        // Start measuring encryption time
        const startTime = performance.now();

        // Read the image
        const imageData = await image.arrayBuffer();

        // Generate random salt and IV
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));

        // Convert password into key material
        const passwordBytes = new TextEncoder().encode(password);

        const keyMaterial = await crypto.subtle.importKey(
            "raw",
            passwordBytes,
            "PBKDF2",
            false,
            ["deriveKey"]
        );

        // Generate encryption key
        const key = await crypto.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt: salt,
                iterations: 600000,
                hash: "SHA-256"
            },
            keyMaterial,
            {
                name: "AES-GCM",
                length: 256
            },
            false,
            ["encrypt"]
        );

        // Encrypt image
        const encryptedData = await crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv: iv
            },
            key,
            imageData
        );

        // Create encrypted file
        // Format: 16-byte salt + 12-byte IV + ciphertext
        const encryptedFile = new Blob(
            [salt, iv, encryptedData],
            { type: "application/octet-stream" }
        );

        // Download encrypted file
        const url = URL.createObjectURL(encryptedFile);
        const link = document.createElement("a");

        link.href = url;
        link.download = image.name + ".enc";

        document.body.appendChild(link);
        link.click();
        link.remove();

        // Stop measuring encryption time
        const endTime = performance.now();
        const encryptionTime = (endTime - startTime).toFixed(2);

        setTimeout(() => URL.revokeObjectURL(url), 1000);

        console.log("Encryption time: " + encryptionTime + " ms");

        showMessage(
            "Image encrypted successfully! Time: " + encryptionTime + " ms",
            true
        );

    } catch (error) {
        console.error("Encryption failed:", error);
        showMessage("Encryption failed. Check the Console.", false);
    }
});

// Decrypt Image
decryptButton.addEventListener("click", async function() {
    const file = imageInput.files[0];
    const password = passwordInput.value;

    if (!file) {
        showMessage("Please select an encrypted file!", false);
        return;
    }

    if (!file.name.toLowerCase().endsWith(".enc")) {
        showMessage("Please select a .enc file!", false);
        return;
    }

    if (password === "") {
        showMessage("Please enter your password!", false);
        return;
    }

    try {
        showMessage("Decrypting image...", true);

        // Start measuring decryption time
        const startTime = performance.now();

        // Read the encrypted file
        const fileData = new Uint8Array(await file.arrayBuffer());

        // Salt (16) + IV (12) + GCM tag (16)
        if (fileData.length < 44) {
            throw new Error("Invalid encrypted file.");
        }

        // Extract salt, IV, and encrypted image
        const salt = fileData.slice(0, 16);
        const iv = fileData.slice(16, 28);
        const encryptedData = fileData.slice(28);

        // Convert password into key material
        const passwordBytes = new TextEncoder().encode(password);

        const keyMaterial = await crypto.subtle.importKey(
            "raw",
            passwordBytes,
            "PBKDF2",
            false,
            ["deriveKey"]
        );

        // Recreate the same encryption key
        const key = await crypto.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt: salt,
                iterations: 600000,
                hash: "SHA-256"
            },
            keyMaterial,
            {
                name: "AES-GCM",
                length: 256
            },
            false,
            ["decrypt"]
        );

        // Decrypt the image
        const decryptedData = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: iv
            },
            key,
            encryptedData
        );

        // Remove .enc from filename
        const originalName = file.name.slice(0, -4);

        // Create downloadable image
        const decryptedFile = new Blob([decryptedData]);
        const url = URL.createObjectURL(decryptedFile);
        const link = document.createElement("a");

        link.href = url;
        link.download = "decrypted_" + originalName;

        document.body.appendChild(link);
        link.click();
        link.remove();

        // Stop measuring decryption time
        const endTime = performance.now();
        const decryptionTime = (endTime - startTime).toFixed(2);

        setTimeout(() => URL.revokeObjectURL(url), 1000);

        console.log("Decryption time: " + decryptionTime + " ms");

        showMessage(
            "Image decrypted successfully! Time: " + decryptionTime + " ms",
            true
        );

    } catch (error) {
        console.error("Decryption failed:", error);

        showMessage(
            "Decryption failed! Wrong password or invalid file.",
            false
        );
    }
});
