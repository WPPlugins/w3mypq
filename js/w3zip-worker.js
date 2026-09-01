/**
 * (C) 2026 axew3.com - w3myPQ - BPQ
 * zip-worker.js
 * Pure, vanilla JavaScript ZIP creator Web Worker.
 * Complies with the PKWARE ZIP specification for files under 4GB.
 */

// Listen for action payload objects passed from the main thread
self.onmessage = async (event) => {
  // Check that the explicit action is requested
  if (event.data && event.data.action === 'ZIP') {
    try {
      const files = event.data.files;
      if (!files || files.length === 0) {
        throw new Error("No files payload provided to the compression engine.");
      }
      
      const zipEntries = [];

      // Progress and compress each file sequentially
      for (const file of files) {
        const compressedBuffer = await compressDeflate(file.buffer);
        
        zipEntries.push({
          name: file.name,
          originalSize: file.buffer.byteLength,
          compressedData: compressedBuffer,
          crc: calculateCRC32(new Uint8Array(file.buffer))
        });
      }

      // Build the final binary archive mapping 
      const finalZipBlob = assembleZip(zipEntries);

      // Return the completed binary blob to the UI thread matching your format
      self.postMessage({ type: 'DONE_ZIP', blob: finalZipBlob });

    } catch (err) {
      // Send error state matching your main thread signature
      self.postMessage({ type: 'ERROR', msg: err.message });
    }
  }
};

/**
 * Standard Browser DEFLATE compression engine.
 * Strips out the ZLIB envelope (2-byte header & 4-byte verification tail)
 * to output raw DEFLATE data required by standard ZIP extractors.
 */
async function compressDeflate(buffer) {
  const stream = new Response(buffer).body.pipeThrough(new CompressionStream('deflate'));
  const compressedBlob = await new Response(stream).blob();
  const fullCompressedBuffer = await compressedBlob.arrayBuffer();
  
  // Slice away ZLIB framing to match RFC 1951 raw deflate formatting
  return fullCompressedBuffer.slice(2, fullCompressedBuffer.byteLength - 4);
}

/**
 * Standard CRC32 Checksum Algorithm.
 * Cross-referenced by operating systems to verify extracted files aren't corrupt.
 */
function calculateCRC32(uint8Array) {
  let crc = 0 ^ (-1);
  for (let i = 0; i < uint8Array.length; i++) {
    let lookup = (crc ^ uint8Array[i]) & 0xFF;
    for (let j = 0; j < 8; j++) {
      lookup = (lookup & 1) ? (0xEDB88320 ^ (lookup >>> 1)) : (lookup >>> 1);
    }
    crc = (crc >>> 8) ^ lookup;
  }
  return (crc ^ (-1)) >>> 0;
}

/**
 * Assembles standalone arrays into structural PK-Zip archives from scratch
 */
function assembleZip(entries) {
  const textEncoder = new TextEncoder();
  const binaryParts = [];
  let currentOffset = 0;
  const centralDirectoryEntries = [];

  // --- Local File Headers & File Data Payloads ---
  for (const entry of entries) {
    const nameBytes = textEncoder.encode(entry.name);
    const compSize = entry.compressedData.byteLength;
    const origSize = entry.originalSize;
    
    // Header block layout: 30 static bytes + string character space
    const lfHeader = new ArrayBuffer(30 + nameBytes.length);
    const view = new DataView(lfHeader);
    
    view.setUint32(0, 0x04034b50, true);        // Signature (PK\x03\x04)
    view.setUint16(4, 20, true);                // Extract version fallback (2.0)
    view.setUint16(6, 0, true);                 // Bit Flags
    view.setUint16(8, 8, true);                 // Compression layout method (8 = DEFLATE)
    view.setUint16(10, 0, true);                // Time (omitted)
    view.setUint16(12, 0, true);                // Date (omitted)
    view.setUint32(14, entry.crc, true);        // Cyclic Redundancy Checksum
    view.setUint32(18, compSize, true);         // Size when compressed
    view.setUint32(22, origSize, true);         // Base size uncompressed
    view.setUint16(26, nameBytes.length, true);  // Filename string character length
    view.setUint16(28, 0, true);                // Extra definitions metadata length
    
    // Append the filename string array directly into the header block
    new Uint8Array(lfHeader, 30).set(nameBytes);
    
    binaryParts.push(lfHeader);
    binaryParts.push(entry.compressedData);

    // Save index locations to build the trailing Central Directory map later
    centralDirectoryEntries.push({
      nameBytes, compSize, origSize, crc: entry.crc, offset: currentOffset
    });

    currentOffset += lfHeader.byteLength + compSize;
  }

  // --- Part 2: Central Directory Structural File Headers ---
  const centralDirectoryOffset = currentOffset;
  let centralDirectoryLength = 0;

  for (const cd of centralDirectoryEntries) {
    // Structural block layout: 46 static bytes + string character space
    const cdHeader = new ArrayBuffer(46 + cd.nameBytes.length);
    const view = new DataView(cdHeader);
    
    view.setUint32(0, 0x02014b50, true);        // Signature (PK\x01\x02)
    view.setUint16(4, 20, true);                // Version compiled by 
    view.setUint16(6, 20, true);                // Extraction requirement version
    view.setUint16(8, 0, true);                 // General bit flags
    view.setUint16(10, 8, true);                // Compression format mapping (8 = DEFLATE)
    view.setUint16(12, 0, true);                // Modification Time
    view.setUint16(14, 0, true);                // Modification Date
    view.setUint32(16, cd.crc, true);           // Checked CRC-32 checksum 
    view.setUint32(20, cd.compSize, true);      // Size compressed
    view.setUint32(24, cd.origSize, true);      // Size uncompressed
    view.setUint16(28, cd.nameBytes.length, true); // Filename string length
    view.setUint16(30, 0, true);                // Extra metadata field size
    view.setUint16(32, 0, true);                // Comment metadata field size
    view.setUint16(34, 0, true);                // Originating disk tracking slot
    view.setUint16(36, 0, true);                // Internal parameters
    view.setUint32(38, 0, true);                // External parameters
    view.setUint32(42, cd.offset, true);        // Address tracking pointer to Local Header
    
    new Uint8Array(cdHeader, 46).set(cd.nameBytes);
    
    binaryParts.push(cdHeader);
    centralDirectoryLength += cdHeader.byteLength;
  }

  // --- Part 3: End of Central Directory Record (EOCD) ---
  // Tells extraction programs where the archive index maps stop and start.
  const eocd = new ArrayBuffer(22);
  const view = new DataView(eocd);
  
  view.setUint32(0, 0x06054b50, true);          // Closing structural signature (PK\x05\x06)
  view.setUint16(4, 0, true);                   // Partition disk assignment number
  view.setUint16(6, 0, true);                   // Directory parsing start disk pointer
  view.setUint16(8, entries.length, true);      // Record elements on current disk partition
  view.setUint16(10, entries.length, true);     // Total combined track elements inside archive
  view.setUint32(12, centralDirectoryLength, true); // Byte size footprint of total Central Directory
  view.setUint32(16, centralDirectoryOffset, true); // Index address location where Central Directory starts
  view.setUint16(20, 0, true);                  // Final closing comment length
  
  binaryParts.push(eocd);

  // Wrap structured parts into standard, browser-readable ZIP archives
  return new Blob(binaryParts, { type: 'application/zip' });
}
