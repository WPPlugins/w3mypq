=== w3mypq ===
Contributors: axewww
Donate link: http://www.paypal.me/alessionanni/
Tags: encryption, post-quantum, file, sharing
Requires at least: 6.2
Tested up to: 7.0
Stable tag: 2.2.0
Requires PHP: 7.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html
Text Domain: w3mypq

Quantum-ready file encryption and sharing for WordPress using modern cryptographic standards and client-side encryption.

== Description ==

w3mypq provides a privacy-focused file encryption and sharing tool for WordPress. Files are encrypted in the user's browser before upload using ML-KEM and AES-GCM.

The plugin combines modern cryptographic standards with low-level binary packing, thread isolation, and forensic memory management. Its low-overhead, browser-based w3Gemini engine supports secure and fast post-quantum file sharing between users.

= Features =

* Implements ML-KEM 1024 for post-quantum key encapsulation.
* Supports ML-DSA 87 signatures for sender verification.
* Encrypts files locally in the browser before upload (Zero-Knowledge).
* Utilizes AES-GCM-256 for symmetric file encryption.
* Leverages SHA-512 for cryptographic integrity verification.
* Supports sharing files with one or more recipients.
* Recipients decrypt files locally using their own private keys.
* Guest mode for local-only encryption and decryption.
* Designed around NIST post-quantum cryptography standards.

= Admin Options =

* Settings page managing: Maximum attachment sizes - Daily user upload quota - User role permissions access - Dynamic file retention limits - Maximum recipients per file. WP admin -> Settings -> w3mypq

= Help and Documentation =

* [Online example](https://www.axew3.com/w3/w3mypq/)
* [User guide](https://www.w3it.org/mypgp/how-to-use-w3mypq/)
* [Documentation](https://www.w3it.org/mypgp/)

== Installation ==

1. Upload the plugin folder to the `/wp-content/plugins/` directory, or install it through the WordPress Plugins screen.
2. Activate the plugin through the Plugins menu in WordPress.
3. Add the shortcode `[w3mypq_short]` to a page or post.
4. Open the page and use the interface to generate keys, encrypt files, and share them with recipients.

= Customization =

To preserve customizations during updates:

1. Copy the `w3mypq-custom` folder from the plugin directory into `/wp-content/plugins/`.
2. Edit:

   * `w3mypq.css`
   * `w3mypq_body.html`
3. The plugin automatically loads these files when present.
4. If the custom files are not found, the default plugin files are used.

== Frequently Asked Questions ==

= What does this plugin do? =

The plugin allows users to encrypt files locally in their browser before sharing or storing them.

It supports post-quantum key encapsulation using ML-KEM and digital signatures using ML-DSA. Encrypted files can be shared with recipients who decrypt them locally using their own private keys.

= Does the server store my private keys? =

No.

Private keys are generated locally in the user's browser and should be stored securely by the user.

The server only stores information necessary for sharing encrypted content, such as public keys and encrypted files.

= What are ML-KEM and ML-DSA? =

ML-KEM and ML-DSA are NIST-standardized post-quantum cryptographic algorithms.

ML-KEM is used for secure key exchange and ML-DSA is used for digital signatures and sender verification.

= What is guest mode? =

Guest mode allows visitors to perform encryption and decryption locally without creating an account.

Files do not need to be uploaded to the server when using guest mode.

= Can I share files with multiple recipients? =

Yes.

Registered users can encrypt files for one or more recipients. Recipients receive access information and can decrypt files locally using their corresponding private keys.

= How is the Noble library used? =

The plugin includes a compiled version of the Noble post-quantum cryptography library.

* [Noble](https://github.com/paulmillr/noble-post-quantum)

The plugin's `/noble` directory contains additional information about the library and its build process.

== Changelog ==

= 2.2.0 =
*Release Date - 06 Jun, 2026*
* Add: Vault Module Maintenance Tools -into the Admin panel settings page to execute targeted administrative cleanup routines on the server vault storage footprint or for testing purpose.
* Fix: Uninstall immediate complete transients cleanup.
* Add: A real-time, visual display placed right on the dashboard to keep registered users informed of their remaining daily secure upload capacity and the exact hour/minute countdown until their 24-hour quota limit resets. It auto update each minute if the page is not reloaded.
* Fix: user's quota check.
* Minor fixes

= 2.1.0 =
*Release Date - 04 Jun, 2026*
* Add: 'Rolling Daily User Quota' option to prevent disk space exhaustion via fast WordPress transients.
* Fix: Resolved an issue where the 'link expired' button would repeatedly reload the same page.
* Fix: Minor bug fixes and performance improvements.

= 2.0.0 =
*Release Date - 02 Jun, 2026*

* Note: this immediate major update to 2.0 version require to change custom HTML/CSS files is used.
* Add: High-capacity file uploads processed seamlessly via an isolated binary slicing chunk loop.
* Add: Dedicated administrative settings page managing maximum attachment sizes, user role permissions access gating, and dynamic file retention limits.
* Fix: Send out email only when required.
* Fix/Add: Migration of temporary tracking tokens to the high-performance WordPress Transients API instead of regular options.


= 1.0.0 =

* Initial public release.
* ML-KEM support.
* ML-DSA support.
* Browser-based file encryption.
* Multi-recipient sharing support.
* Guest mode support.
* Current version is subject to PHP upload limits imposed by the hosting environment.
* Large-file upload optimization is planned for future releases.
