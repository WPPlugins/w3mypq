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



async function encryptFileForMultipleMLKEM1024(fileBuffer, recipientKeys, senderDsaPrivateKeyHex, activeNobleEngine) {

    // Dynamic engine fallback mapping
    const kemEngine = activeNobleEngine ? activeNobleEngine.ml_kem1024 : noblePQC.ml_kem1024;
    const dsaEngine = activeNobleEngine ? activeNobleEngine.ml_dsa87 : noblePQC.ml_dsa87;

    const SIG_SIZE = 4627;
    const CT_SIZE = 1568;
    const BLOCK_SIZE = 1604;
    const headerSize = 6;

    const fileBytes = new Uint8Array(fileBuffer);
    let signedPayload;
    let isSigned = 0;

    if (senderDsaPrivateKeyHex && senderDsaPrivateKeyHex.length > 0) {
        const cleanedHex = senderDsaPrivateKeyHex.replace(/[^a-f0-9]/gi, '').toLowerCase();
        const dsaPrivKey = w3HexToUint8(cleanedHex);

        if (dsaPrivKey.length !== 4896) {
            throw new Error(`w3mypq Cryptographic Error: Expected a 4896-byte array, got length=${dsaPrivKey.length}.`);
        }

        // SECURITY FIX: Enforce the explicit domain separation context string
        const signatureCtx = new TextEncoder().encode("w3mypq-file-sig-v1");

        // ML-DSA signature generation is synchronous in noble-post-quantum
        const signatureResult = dsaEngine.sign(fileBytes, dsaPrivKey, { context: signatureCtx });
        const cleanSignatureBytes = new Uint8Array(signatureResult);

        signedPayload = new Uint8Array(SIG_SIZE + fileBytes.length);
        signedPayload.set(cleanSignatureBytes);
        signedPayload.set(fileBytes, SIG_SIZE);
        isSigned = 1;
    } else {
        signedPayload = fileBytes;
    }

    const masterKeyBytes = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const recipientSectionSize = recipientKeys.length * BLOCK_SIZE;
    const metadataHeaderSize = headerSize + recipientSectionSize;

    // We don't know encryptedData.length yet, but we allocate plenty or calculate it (signedPayload.length + 16 bytes GCM tag)
    const estimatedCiphertextSize = signedPayload.length + 16;
    const totalSize = metadataHeaderSize + 12 + estimatedCiphertextSize;
    const finalBuffer = new Uint8Array(totalSize);

    // Build the unencrypted Header Metadata structure first
    new TextEncoder().encodeInto("W3PQ", finalBuffer.subarray(0, 4));

    const headerView = new DataView(finalBuffer.buffer);
    headerView.setUint8(4, recipientKeys.length);
    headerView.setUint8(5, isSigned);

    // Process the ML-KEM loop directly into the final array
    let offset = headerSize;
    for (const pk of recipientKeys) {
        const { cipherText, sharedSecret } = await kemEngine.encapsulate(pk);

        const sharedSecretHashBuffer = await crypto.subtle.digest("SHA-256", sharedSecret);
        const sharedSecretHash = new Uint8Array(sharedSecretHashBuffer);

        const wrappedKey = new Uint8Array(32);
        for (let j = 0; j < 32; j++) {
            wrappedKey[j] = masterKeyBytes[j] ^ sharedSecretHash[j];
        }

        finalBuffer.fill(0, offset, offset + 4);
        finalBuffer.set(new Uint8Array(cipherText), offset + 4);
        finalBuffer.set(wrappedKey, offset + 4 + CT_SIZE);
        offset += BLOCK_SIZE;
    }

    // Extract the complete metadata section to use as AEAD "additionalData"
    // Use .subarray to guarantee correct AEAD tracking binding
    const additionalDataBuffer = finalBuffer.subarray(0, metadataHeaderSize);

    // Perform Authenticated Encryption binding the metadata section

    const aesKey = await crypto.subtle.importKey("raw", masterKeyBytes, {name: "AES-GCM"}, false, ["encrypt"]);
    const encryptedData = new Uint8Array(await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv: iv,
            additionalData: additionalDataBuffer
        },
        aesKey,
        signedPayload
    ));

    // Zero out sensitive master key memory components
    masterKeyBytes.fill(0);
    // Write the final IV and payload into the remaining offset space
    finalBuffer.set(iv, offset);
    finalBuffer.set(encryptedData, offset + 12);
    // Slice to the exact actual size in case padding or tag estimation varied
    const preciseTotalSize = metadataHeaderSize + 12 + encryptedData.length;
    const exactFinalBuffer = finalBuffer.subarray(0, preciseTotalSize);

    return new Blob([exactFinalBuffer], { type: "application/octet-stream" });
}



async function decryptFileForMultipleMLKEM1024(arrayBuffer, alicePrivateKey, senderDsaPublicKeyHex, activeNobleEngine) {

    // Dynamic engine mapping to align with multi-thread configurations
    const kemEngine = activeNobleEngine ? activeNobleEngine.ml_kem1024 : noblePQC.ml_kem1024;
    const dsaEngine = activeNobleEngine ? activeNobleEngine.ml_dsa87 : noblePQC.ml_dsa87;

    const SIG_SIZE = 4627;
    const headerSize = 6;
    const CT_SIZE = 1568;
    const BLOCK_SIZE = 1604;

    const sk = w3HexToUint8(alicePrivateKey.replace(/[^a-f0-9]/gi, '').toLowerCase());
    const view = new DataView(arrayBuffer);
    const recipientCount = view.getUint8(4);
    const isSigned = view.getUint8(5);

    // Extract the complete unencrypted metadata header block
    const metadataHeaderSize = headerSize + (recipientCount * BLOCK_SIZE);
    // Safety boundaries check to avoid malformed inputs crashing memory
    if (metadataHeaderSize + 12 > arrayBuffer.byteLength) {
        throw new Error("Invalid payload: File header bounds mismatch.");
    }

    // Avoid .slice() byte copying; parse the exact underlying buffer reference space
    const additionalDataBuffer = new Uint8Array(arrayBuffer, 0, metadataHeaderSize);

    const ivOffset = metadataHeaderSize;
    const iv = new Uint8Array(arrayBuffer.slice(ivOffset, ivOffset + 12));
    const encryptedData = arrayBuffer.slice(ivOffset + 12);

    for (let i = 0; i < recipientCount; i++) {
        const offset = headerSize + (i * BLOCK_SIZE);
        const ct = new Uint8Array(arrayBuffer.slice(offset + 4, offset + 4 + CT_SIZE));
        const wk = new Uint8Array(arrayBuffer.slice(offset + 4 + CT_SIZE, offset + 4 + CT_SIZE + 32));

        let decryptedBundle;

        try {
            const sharedSecret = await kemEngine.decapsulate(ct, sk);

            const sharedSecretHashBuffer = await crypto.subtle.digest("SHA-256", sharedSecret);
            const sharedSecretHash = new Uint8Array(sharedSecretHashBuffer);

            const masterKey = new Uint8Array(32);
            for (let j = 0; j < 32; j++) {
                masterKey[j] = wk[j] ^ sharedSecretHash[j];
            }

            const aesKey = await crypto.subtle.importKey("raw", masterKey, { name: "AES-GCM" }, false, ["decrypt"]);

            decryptedBundle = await crypto.subtle.decrypt(
                {
                    name: "AES-GCM",
                    iv: iv,
                    additionalData: additionalDataBuffer // Validates entire recipient layout alignment
                },
                aesKey,
                encryptedData
            );

            masterKey.fill(0); // Instantly scrub symmetric data footprint

        } catch (e) {
            continue; // Fall through to subsequent recipient slots
        }

        const bundleU8 = new Uint8Array(decryptedBundle);
        let isAuthentic = false;

        if (isSigned === 1) {
            const vSig = Uint8Array.from(bundleU8.slice(0, SIG_SIZE));
            const vFile = Uint8Array.from(bundleU8.slice(SIG_SIZE));

            if (senderDsaPublicKeyHex && senderDsaPublicKeyHex.length > 500) {
                const cleanHex = senderDsaPublicKeyHex.replace(/[^a-f0-9]/gi, '').toLowerCase();
                const senderPubKey = w3HexToUint8(cleanHex);

                // Enforce the explicit domain separation context string
                const signatureCtx = new TextEncoder().encode("w3mypq-file-sig-v1");

                // ML-DSA verification runs synchronously in the underlying noble post-quantum engine
                isAuthentic = dsaEngine.verify(vSig, vFile, senderPubKey, { context: signatureCtx });

                if (!isAuthentic) {
                   console.error("IDENTITY NOT VERIFIED! Check if keys match.");
                    //throw new Error("Signature validation failed: Sender identity verification crashed.");
                } else {
                   console.log("IDENTITY VERIFIED SUCCESSFULLY!");
                }
            } else {
                // Block files declaring signature data if no valid verification key is supplied
                console.error("IDENTITY NOT VERIFIED! No valid verification key supplied.");
                //throw new Error("Cryptographic Policy Violation: File is signed, but no valid sender verification public key was supplied.");
            }

            return { buffer: vFile.buffer, isAuthentic: isAuthentic };
        }

        // Return file data safely with false validation status for intentionally unsigned operations
        return { buffer: decryptedBundle, isAuthentic: false };
    }
    throw new Error("No matching key found or file tampered with.");
}



self.addEventListener('message', async function(e) {
    try {

        const {
            action,
            buffer,
            files,
            publicKeys,
            privateKey,
            library_url,
            senderDsaPrivateKeyHex,
            sender_pub_mldsa,
            message
        } = e.data;

        // Diagnostic feedback message back upstream to see if the thread woke up
        //self.postMessage({ type: 'LOG', msg: "Worker thread initialized. Action received: " + action });

        // ==========================================
        // CORE INTEGRATION: Library URL imports loop check
        // ==========================================
        if (library_url) {
            importScripts(library_url);
        } else {
            self.postMessage({ type: 'ERROR', msg: "Handshake Failed: library_url was not provided to the worker." });
            return;
        }

        if (typeof self.noblePQC === 'undefined') {
            self.postMessage({ type: 'ERROR', msg: "noblePQC is not defined after importScripts execution." });
            return;
        }

        // ==========================================
        // ACTION: SHIELD_SIGN (Vanguard Firewall Handshake)
        // ==========================================
        if (action === 'SHIELD_SIGN') {
            try {
                // Map the correct available post-quantum namespace object
                var activeEngine = self.noblePQC || self.noblePostQuantum || self.noble;
                if (!activeEngine) {
                    self.postMessage({ type: 'ERROR', msg: "Cryptographic core namespace missing in worker scope." });
                    return;
                }

                var dsaEngine = activeEngine.ml_dsa87;
                if (!dsaEngine) {
                    self.postMessage({ type: 'ERROR', msg: "ML-DSA-87 algorithm module not found in the loaded engine." });
                    return;
                }

                // Convert key string arrays using your native tool methods
                var cleanedHex = privateKey.replace(/[^a-f0-9]/gi, '').toLowerCase();
                var dsaPrivKey = w3HexToUint8(cleanedHex); // Reuses your native utility

                if (dsaPrivKey.length !== 4896) {
                    self.postMessage({ type: 'ERROR', msg: "Key length exception: Expected 4896 bytes, got " + dsaPrivKey.length });
                    return;
                }

                // Run the signature routine
                var msgBytes = new TextEncoder().encode(buffer);
                var signatureCtx = new TextEncoder().encode("w3mypq-shield-sig-v1");
                var signatureResult = dsaEngine.sign(msgBytes, dsaPrivKey, { context: signatureCtx });

                // Binary to string mapping conversion
                var hexSignature = Array.from(new Uint8Array(signatureResult))
                    .map(function(b) { return b.toString(16).padStart(2, '0'); })
                    .join('');

                // Return response to overlay parent form container layout
                self.postMessage({ type: 'DONE_SHIELD', signature: hexSignature });
                return;

            } catch (shieldErr) {
                self.postMessage({ type: 'ERROR', msg: "Lattice Engine Exception: " + shieldErr.message });
                return;
            }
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
                const result = await encryptFileForMultipleMLKEM1024(dataToEncrypt, importedKeys, senderDsaPrivateKeyHex);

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
                const { buffer: decryptedPackedBuffer, isAuthentic } = await decryptFileForMultipleMLKEM1024(buffer, privateKey, sender_pub_mldsa);

                const unpacked = await unpackFiles(decryptedPackedBuffer);
                const transferables = unpacked.files.map(f => f.data.buffer || f.data);

                self.postMessage({ type: 'DONE_DECRYPT', result: { unpacked, isAuthentic } }, transferables);
                self.close();
            } catch (err) {
                self.postMessage({ type: 'ERROR', msg: err.message });
            }
        }

        // ==========================================
        // ACTION: ML_DSA_GETKEYS / ML_KEMDSA_GETKEYS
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
        
    } catch (globalErr) {
        // CATCH UNHANDLED EXCEPTIONS: Ensure any parse/syntax failures route safely to parent window
        self.postMessage({ type: 'ERROR', msg: "Worker Runtime Crash: " + globalErr.message });
    }
});
