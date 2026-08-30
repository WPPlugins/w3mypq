================================================================================
w3mypq - Transparent Verification and Custom Optimized Build Recipe
================================================================================

UPDATED to Noble PQC 0.7.1

To build use:

// entry.js
export { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
export { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
export { randomBytes } from '@noble/post-quantum/utils.js';

// Then

node node_modules/esbuild/bin/esbuild entry.js --bundle --minify --format=iife --global-name=noblePQC --target=es2020 --outfile=noble-mlkem-mldsa-0.7.1.js

--------------------------------------
------------------- NOTE -------------------
--------------------------------------

Our production cryptographic asset file (/noble/noble-mlkem-mldsa-0.6.1.js) was 
compiled straight from the raw source files matching FIPS 203/204 parameters.

OPTIMIZATION NOTE:
To ensure maximum speed, reduced memory usage, and zero dead code, this file was 
custom-compiled using treeshaking to strip unused modules (Falcon and SLH-DSA). 
It contains ONLY the active ML-KEM and ML-DSA primitives utilized by our web worker.

REPRODUCTION METHOD:
1. Fetch base node package from standard repository channels:
   $ npm install @noble/post-quantum@0.6.1 esbuild
2. Source entry point references standard ESM modules directly.
3. Compiling command:
   $ npx esbuild entry.js --bundle --format=iife --outfile=noble-mlkem-mldsa-0.6.1.js
4. Minification routines have been completely disabled. 

The original, uncompiled source code files are provided within our (/noble/) 
directory for verification by the WordPress.org safety audit board.
