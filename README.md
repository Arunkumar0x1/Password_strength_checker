# Password Strength Analyzer

A focused browser-based tool that evaluates user-entered passwords and teaches basic password security concepts.

## Features

- Password length checks
- Complexity checks for uppercase, lowercase, numbers, and symbols
- Character uniqueness scoring
- Common password detection
- Dictionary word detection
- Sequence, repeated character, keyboard pattern, and alternating pattern detection
- Entropy calculation in bits
- Estimated offline crack time
- Detailed score breakdown:
  - Length score
  - Complexity score
  - Pattern safety
  - Uniqueness score
- Stronger passphrase-style password suggestions, such as `River#Moon92!Glass`
- Local password reuse prevention using SHA-256 hashes in browser storage
- Breached password detection using Have I Been Pwned k-anonymity API
- Learning tips about password security
- Responsive dark UI for desktop and mobile

## Privacy and Security

- Password analysis runs locally in the browser.
- Passwords are not logged or stored as plaintext.
- Reuse prevention stores only SHA-256 hashes in `localStorage` after the user clicks **Remember Hash**.
- Breach detection sends only the first five characters of a SHA-1 hash prefix to Have I Been Pwned, never the password itself.
- A production server/database version should use a slow password hashing algorithm such as bcrypt or Argon2 for stored password history hashes.

## How to Run

Open `index.html` in a browser.

## Files

- `index.html` - App structure
- `styles.css` - Responsive visual design
- `script.js` - Password scoring, entropy, crack-time, hashing, reuse, and breach-check logic
