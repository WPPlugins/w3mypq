/* w3myPQ Worker -->
<!-- (C) 2026 axew3.com -->
*/

    var dec = new TextDecoder();
    var enc = new TextEncoder();
    let authorIsAuthentic = isAuthentic = false;

async function genkeys() {
    return new Promise((resolve) => {
     resolve(mlKemDsaGetKeys());
    });
}


  async function mlKemDsaGetKeys() {

  //console.log("PQ KeyGen Started...");
   const { ml_kem1024, ml_dsa87, randomBytes } = noblePQC;

   const mlkemKeys = await ml_kem1024.keygen();

   const seed = randomBytes(32);
   const dsaKeys = ml_dsa87.keygen(seed);

   const toHex = (u8) => Array.from(u8).map(b => b.toString(16).padStart(2, '0')).join('');

    // Convert to Hex to show the user
    let pubHex = toHex(mlkemKeys.publicKey);
    let privHex = toHex(mlkemKeys.secretKey);

    let pubDsa = toHex(dsaKeys.publicKey);
    let privDsa = toHex(dsaKeys.secretKey);

    //alert("ML-KEM (Encryption) and ML-DSA (Identity) Keys Generated!");
    //console.log([pubHex, privHex, pubDsa, privDsa]);

    return [pubHex, privHex, pubDsa, privDsa];
}


  async function deriveKey(password, salt) {
        const passwordKey = await crypto.subtle.importKey(
            "raw", enc.encode(password), { name: "PBKDF2" }, false, ["deriveKey"]
        );
        password='';
        return await crypto.subtle.deriveKey(
            { name: "PBKDF2", salt: salt, iterations: 700000, hash: "SHA-512" },
            passwordKey,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
   }


async function packFiles(files) {
    let totalSize = 12;
    const archiveTimestamp = BigInt(Date.now());
    const fileDataObjects = [];

    for (const file of files) {
        // FIX: Ensure we are handling the buffer correctly
        const data = file.buffer instanceof ArrayBuffer ? file.buffer : await file.arrayBuffer();
        const nameBytes = enc.encode(file.name);

        fileDataObjects.push({ nameBytes, data, size: data.byteLength });
        totalSize += 8 + nameBytes.length + data.byteLength;
    }

    const packed = new Uint8Array(totalSize);
    const view = new DataView(packed.buffer);

    view.setUint32(0, files.length, true);
    view.setBigUint64(4, archiveTimestamp, true);

    let offset = 12;
    for (const file of fileDataObjects) {
        // Name Metadata
        view.setUint32(offset, file.nameBytes.length, true);
        offset += 4;
        packed.set(file.nameBytes, offset);
        offset += file.nameBytes.length;

        // Data Metadata
        view.setUint32(offset, file.size, true);
        offset += 4;
        packed.set(new Uint8Array(file.data), offset);
        offset += file.size;
    }

    // Return the Uint8Array itself (for AES) or the .buffer
    return packed;
}


async function unpackFiles(packedBuffer) {
    const view = new DataView(packedBuffer);
    const dec = new TextDecoder();

    // Read Header
    const fileCount = view.getUint32(0, true);
    const timestampBigInt = view.getBigUint64(4, true);
    const timestamp = Number(timestampBigInt);

    console.log(`Unpacking ${fileCount} files created at:`, new Date(Number(timestamp)));

    const extractedFiles = [];
    let offset = 12; // Start after the 12-byte header

    for (let i = 0; i < fileCount; i++) {
        // Read Name Length (4 bytes)
        const nameLen = view.getUint32(offset, true);
        offset += 4;

        // Read Name
        const nameBytes = new Uint8Array(packedBuffer, offset, nameLen);
        const fileName = dec.decode(nameBytes);
        offset += nameLen;

        // Read File Size (4 bytes)
        const fileSize = view.getUint32(offset, true);
        offset += 4;

        // Extract File Data
        // We use .slice() to give each file its own independent memory space
        const fileData = packedBuffer.slice(offset, offset + fileSize);
        offset += fileSize;

        extractedFiles.push({
            name: fileName,
            data: fileData, // This is an ArrayBuffer/Uint8Array
            size: fileSize
        });
    }

        return {
        files: extractedFiles,
        archiveDate: new Date(timestamp)
    };
}


function w3HexToUint8(hexInput) {
    // Handle if it's an array from WP
    let hex = Array.isArray(hexInput) ? hexInput[0] : hexInput;

    // Aggressive cleaning
    hex = String(hex).replace(/[^0-9a-fA-F]/g, '');

    //console.log("Worker Hex String Length:", hex.length); // MUST be 3136

    const byteLen = hex.length / 2;
    const result = new Uint8Array(byteLen);

    for (let i = 0; i < byteLen; i++) {
        // Use substring to pull 2 chars and convert to 1 byte
        result[i] = parseInt(hex.substring(i * 2, (i * 2) + 2), 16);
    }

    //console.log("Worker Byte Result Length:", result.length); // MUST be 1568
    return result;
}


function hexToUint8Array(hexInput) {


  // If it's an array take the first element
  let hexString = Array.isArray(hexInput) ? hexInput[0] : hexInput;

  // Ensure it is actually a string before calling .replace()
  if (typeof hexString !== 'string') {
    console.error("Critical: Public Key is missing or not a string!", hexString);
    return new Uint8Array(0);
  }

  // Clean and convert
  hexString = hexString.replace(/\s/g, '');
  const result = new Uint8Array(hexString.length / 2);
  for (let i = 0; i < result.length; i++) {
    result[i] = parseInt(hexString.substr(i * 2, 2), 16);
  }
  return result;
}



async function encryptFileForMultipleMLKEM1024(fileBuffer, recipientKeys, library_url, senderDsaPrivateKeyHex) {

    const kemEngine = noblePQC.ml_kem1024;
    const dsaEngine = noblePQC.ml_dsa87;

    const SIG_SIZE = 4627;
    const CT_SIZE = 1568;
    const BLOCK_SIZE = 1604;
    const headerSize = 6;

    const fileBytes = new Uint8Array(fileBuffer);
    let signedPayload;
    let isSigned = 0;

    if (senderDsaPrivateKeyHex && senderDsaPrivateKeyHex.length > 0) {
        const dsaPrivKey = w3HexToUint8(senderDsaPrivateKeyHex.replace(/[^a-f0-9]/gi, '').toLowerCase());
        const signature = dsaEngine.sign(fileBytes, dsaPrivKey, { context: new Uint8Array(0) });

        signedPayload = new Uint8Array(SIG_SIZE + fileBytes.length);
        signedPayload.set(signature);
        signedPayload.set(fileBytes, SIG_SIZE);
        isSigned = 1;
    } else {
        signedPayload = fileBytes;
    }

    const masterKeyBytes = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    // Calculate total buffer allocation upfront
    const recipientSectionSize = recipientKeys.length * BLOCK_SIZE;
    const metadataHeaderSize = headerSize + recipientSectionSize;

    // 1. Initialize the final output array
    // We don't know encryptedData.length yet, but we allocate plenty or calculate it (signedPayload.length + 16 bytes GCM tag)
    const estimatedCiphertextSize = signedPayload.length + 16;
    const totalSize = metadataHeaderSize + 12 + estimatedCiphertextSize;
    const finalBuffer = new Uint8Array(totalSize);

    // 2. Build the unencrypted Header Metadata structure first
    new TextEncoder().encodeInto("W3PQ", finalBuffer.subarray(0, 4));
    finalBuffer[4] = recipientKeys.length;
    finalBuffer[5] = isSigned;

    // 3. Process the ML-KEM loop directly into the final array
    let offset = headerSize;
    for (const pk of recipientKeys) {
        const { cipherText, sharedSecret } = await kemEngine.encapsulate(pk);
        const wrappedKey = new Uint8Array(32);
        for (let j = 0; j < 32; j++) {
            wrappedKey[j] = masterKeyBytes[j] ^ sharedSecret[j];
        }
        finalBuffer.set(new Uint8Array(4), offset);
        finalBuffer.set(new Uint8Array(cipherText), offset + 4);
        finalBuffer.set(wrappedKey, offset + 4 + CT_SIZE);
        offset += BLOCK_SIZE;
    }

    // 4. Extract the complete metadata section to use as AEAD "additionalData"
    const additionalDataBuffer = finalBuffer.subarray(0, metadataHeaderSize);

    // 5. Perform Authenticated Encryption binding the metadata section
    const aesKey = await crypto.subtle.importKey("raw", masterKeyBytes, {name: "AES-GCM"}, false, ["encrypt"]);
    const encryptedData = new Uint8Array(await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv: iv,
            additionalData: additionalDataBuffer // Cryptographically binds all recipient blocks
        },
        aesKey,
        signedPayload
    ));

    // Zero out sensitive master key memory components
    masterKeyBytes.fill(0);

    // 6. Write the final IV and payload into the remaining offset space
    finalBuffer.set(iv, offset);
    finalBuffer.set(encryptedData, offset + 12);

    // Slice to the exact actual size in case padding or tag estimation varied
    const preciseTotalSize = metadataHeaderSize + 12 + encryptedData.length;
    const exactFinalBuffer = finalBuffer.subarray(0, preciseTotalSize);

    return new Blob([exactFinalBuffer], { type: "application/octet-stream" });
}




async function decryptFileForMultipleMLKEM1024(arrayBuffer, alicePrivateKey, library_url, senderDsaPublicKeyHex) {

    const kemEngine = noblePQC.ml_kem1024;
    const dsaEngine = noblePQC.ml_dsa87;

    const SIG_SIZE = 4627;
    const headerSize = 6;
    const CT_SIZE = 1568;
    const BLOCK_SIZE = 1604;

    const sk = w3HexToUint8(alicePrivateKey.replace(/[^a-f0-9]/gi, '').toLowerCase());
    const view = new DataView(arrayBuffer);
    const recipientCount = view.getUint8(4);
    const isSigned = view.getUint8(5);

    // --- NEW AEAD STRATEGY: PREPARE ADDITIONAL DATA ---
    // Extract the complete unencrypted metadata header block
    const metadataHeaderSize = headerSize + (recipientCount * BLOCK_SIZE);

    // Safety boundaries check to avoid malformed inputs crashing memory
    if (metadataHeaderSize + 12 > arrayBuffer.byteLength) {
        throw new Error("Invalid payload: File header bounds mismatch.");
    }

    const additionalDataBuffer = new Uint8Array(arrayBuffer, 0, metadataHeaderSize);
    // --------------------------------------------------

    const ivOffset = metadataHeaderSize;
    const iv = new Uint8Array(arrayBuffer.slice(ivOffset, ivOffset + 12));
    const encryptedData = arrayBuffer.slice(ivOffset + 12);

    for (let i = 0; i < recipientCount; i++) {
        const offset = headerSize + (i * BLOCK_SIZE);
        const ct = new Uint8Array(arrayBuffer.slice(offset + 4, offset + 4 + CT_SIZE));
        const wk = new Uint8Array(arrayBuffer.slice(offset + 4 + CT_SIZE, offset + 4 + CT_SIZE + 32));

        try {
            const sharedSecret = await kemEngine.decapsulate(ct, sk);
            const masterKey = new Uint8Array(32);
            for (let j = 0; j < 32; j++) masterKey[j] = wk[j] ^ sharedSecret[j];

            const aesKey = await crypto.subtle.importKey("raw", masterKey, { name: "AES-GCM" }, false, ["decrypt"]);

            // --- UPDATED AEAD DECRYPTION CALL ---
            const decryptedBundle = await crypto.subtle.decrypt(
                {
                    name: "AES-GCM",
                    iv: iv,
                    additionalData: additionalDataBuffer // Validates entire recipient layout alignment
                },
                aesKey,
                encryptedData
            );
            // ------------------------------------

            // Memory cleanup of local key array
            masterKey.fill(0);

            const bundleU8 = new Uint8Array(decryptedBundle);

            if (isSigned === 1) {
                const vSig = Uint8Array.from(bundleU8.slice(0, SIG_SIZE));
                const vFile = Uint8Array.from(bundleU8.slice(SIG_SIZE));

                if (senderDsaPublicKeyHex && senderDsaPublicKeyHex.length > 500) {
                    const cleanHex = senderDsaPublicKeyHex.replace(/[^a-f0-9]/gi, '').toLowerCase();
                    const senderPubKey = w3HexToUint8(cleanHex);

                    isAuthentic = await dsaEngine.verify(vSig, vFile, senderPubKey, { context: new Uint8Array(0) });

                    if (!isAuthentic) {
                        authorIsAuthentic = isAuthentic;
                        console.error("IDENTITY NOT VERIFIED! ? Check if keys match.");
                        throw new Error("Signature validation failed."); // Force exit instead of leaking text
                    } else {
                        authorIsAuthentic = isAuthentic;
                        console.log("IDENTITY VERIFIED SUCCESSFULLY!");
                    }
                }
                return vFile.buffer;
            }
            return decryptedBundle;
        } catch (e) {
            // Continue trying other recipient blocks if a standard error happens
            continue;
        }
    }
    throw new Error("No matching key found or file tampered with.");
}



self.onmessage = async (e) => {
    // Destructure everything sent from the main thread
    const {
        action,
        buffer,
        files,
        publicKeys,
        privateKey,
        library_url,
        senderDsaPrivateKeyHex,
        sender_pub_mldsa
    } = e.data;


    // Synchronously import noble library using the path sent from PHP
    if (library_url) {
        try {
            importScripts(library_url);
        } catch (importError) {
            self.postMessage({ type: 'ERROR', msg: "Worker failed to import library: " + importError.message });
            return;
        }
    } else {
        self.postMessage({ type: 'ERROR', msg: "Security Handshake Failed: library_url was not provided to the worker." });
        return;
    }

    // Double check that noblePQC successfully attached itself to the worker scope
    if (typeof self.noblePQC === 'undefined') {
        self.postMessage({ type: 'ERROR', msg: "noblePQC is not defined after importScripts execution." });
        return;
    }

    // ==========================================
    // ACTION: MLKEM_ENCRYPT
    // ==========================================
    if (action === 'MLKEM_ENCRYPT') {
        const importedKeys = publicKeys.map(keyHex => {
            const bytes = hexToUint8Array(keyHex);
            if (bytes.length !== 1568) {
                throw new Error(`Invalid Key Length! Expected 1568, got ${bytes.length}.`);
            }
            return bytes;
        });

        try {
            let dataToEncrypt = (files && files.length > 0) ? await packFiles(files) : buffer;
            const result = await encryptFileForMultipleMLKEM1024(dataToEncrypt, importedKeys, library_url, senderDsaPrivateKeyHex);

            self.postMessage({ type: 'DONE', result: result });
        } catch (err) {
            self.postMessage({ type: 'ERROR', msg: "Key Import Failed: " + err.message });
        }
    }

    // ==========================================
    // ACTION: MLKEM_DECRYPT
    // ==========================================
    if (action === 'MLKEM_DECRYPT') {
        try {
            const decryptedPackedBuffer = await decryptFileForMultipleMLKEM1024(buffer, privateKey, library_url, sender_pub_mldsa);

            const unpacked = await unpackFiles(decryptedPackedBuffer);
            const transferables = unpacked.files.map(f => f.data.buffer || f.data);

            self.postMessage({ type: 'DONE_DECRYPT', result: { unpacked, isAuthentic } }, transferables);
            self.close();
        } catch (err) {
            self.postMessage({ type: 'ERROR', msg: err.message });
        }
    }

    // ==========================================
    // ACTION: ML_KEMDSA_GETKEYS
    // ==========================================
    if (action === 'ML_KEMDSA_GETKEYS') {
        try {
            let keysRes = await genkeys();
            self.postMessage({ type: 'DONE_KEYS', result: [...keysRes] });
            self.close();
        } catch (err) {
            self.postMessage({ type: 'ERROR', msg: err.message });
        }
    }
};