const passwordInput = document.querySelector('#password');
const togglePasswordButton = document.querySelector('#togglePassword');
const scoreLabel = document.querySelector('#scoreLabel');
const ratingLabel = document.querySelector('#ratingLabel');
const meterFill = document.querySelector('#meterFill');
const entropyLabel = document.querySelector('#entropyLabel');
const entropyHelp = document.querySelector('#entropyHelp');
const crackTimeLabel = document.querySelector('#crackTimeLabel');
const reuseLabel = document.querySelector('#reuseLabel');
const reuseHelp = document.querySelector('#reuseHelp');
const breachLabel = document.querySelector('#breachLabel');
const breachHelp = document.querySelector('#breachHelp');
const breakdownList = document.querySelector('#breakdownList');
const checksList = document.querySelector('#checksList');
const suggestionsList = document.querySelector('#suggestionsList');
const tipsList = document.querySelector('#tipsList');
const alternativeText = document.querySelector('#alternativeText');
const copyAlternativeButton = document.querySelector('#copyAlternative');
const rememberPasswordButton = document.querySelector('#rememberPassword');

const STORAGE_KEY = 'password-strength-analyzer:known-password-hashes';
const guessesPerSecond = 100_000_000_000;

const commonPasswords = new Set([
  'password',
  '123456',
  '123456789',
  'qwerty',
  'abc123',
  'password1',
  'password123',
  'admin',
  'welcome',
  'letmein',
  'iloveyou',
  '111111',
  '123123',
]);

const dictionaryWords = [
  'password',
  'welcome',
  'admin',
  'login',
  'user',
  'india',
  'football',
  'computer',
  'secret',
  'dragon',
  'monkey',
  'summer',
  'master',
  'hello',
];

const keyboardPatterns = ['qwerty', 'asdf', 'zxcv', '1234', 'abcd', '9876', 'qaz', '1q2w'];
const passphraseWords = ['River', 'Moon', 'Glass', 'Nova', 'Cedar', 'Pixel', 'Orbit', 'Maple'];
const passphraseSymbols = ['#', '!', '$', '?', '@', '%'];
let currentAlternative = '';
let currentPasswordHash = '';
let breachController = null;

function hasSequentialCharacters(value) {
  const normalized = value.toLowerCase();

  for (let index = 0; index < normalized.length - 2; index += 1) {
    const first = normalized.charCodeAt(index);
    const second = normalized.charCodeAt(index + 1);
    const third = normalized.charCodeAt(index + 2);

    if (second === first + 1 && third === second + 1) {
      return true;
    }
  }

  return false;
}

function hasRepeatedCharacters(value) {
  return /(.)\1{2,}/.test(value);
}

function hasAlternatingPattern(value) {
  return /^(.{1,3})\1{2,}$/i.test(value);
}

function hasKeyboardPattern(value) {
  const normalized = value.toLowerCase();
  return keyboardPatterns.some((pattern) => normalized.includes(pattern));
}

function findDictionaryWords(value) {
  const normalized = value.toLowerCase();
  return dictionaryWords.filter((word) => normalized.includes(word));
}

function estimateUniqueness(value) {
  if (!value) {
    return 0;
  }

  return new Set(value).size / value.length;
}

function getCharacterPoolSize(value) {
  let pool = 0;

  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/\d/.test(value)) pool += 10;
  if (/[^A-Za-z0-9\s]/.test(value)) pool += 33;
  if (/\s/.test(value)) pool += 1;
  if (/[^\x00-\x7F]/.test(value)) pool += 80;

  return pool;
}

function calculateEntropy(value) {
  if (!value) {
    return 0;
  }

  const rawEntropy = value.length * Math.log2(Math.max(getCharacterPoolSize(value), 1));
  const penalties = [
    commonPasswords.has(value.toLowerCase()) ? 45 : 0,
    findDictionaryWords(value).length ? 14 : 0,
    hasSequentialCharacters(value) ? 10 : 0,
    hasRepeatedCharacters(value) ? 10 : 0,
    hasKeyboardPattern(value) ? 10 : 0,
    hasAlternatingPattern(value) ? 8 : 0,
  ];

  return Math.max(0, rawEntropy - penalties.reduce((total, penalty) => total + penalty, 0));
}

function formatCrackTime(entropy) {
  if (entropy <= 0) return 'Instantly';

  const seconds = 2 ** entropy / guessesPerSecond;

  if (seconds < 1) return 'Instantly';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;

  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} minutes`;

  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)} hours`;

  const days = hours / 24;
  if (days < 365) return `${Math.round(days)} days`;

  const years = days / 365;
  if (years < 1_000_000) return `${Math.round(years).toLocaleString()} years`;

  return 'Millions of years';
}

function cryptoRandomNumber(min, max) {
  const range = max - min + 1;
  const randomValues = new Uint32Array(1);
  crypto.getRandomValues(randomValues);
  return min + (randomValues[0] % range);
}

function pickRandom(items) {
  return items[cryptoRandomNumber(0, items.length - 1)];
}

function buildPassphraseAlternative() {
  const first = pickRandom(passphraseWords);
  let second = pickRandom(passphraseWords);
  let third = pickRandom(passphraseWords);

  while (second === first) second = pickRandom(passphraseWords);
  while (third === first || third === second) third = pickRandom(passphraseWords);

  return `${first}${pickRandom(passphraseSymbols)}${second}${cryptoRandomNumber(10, 99)}${pickRandom(
    passphraseSymbols,
  )}${third}`;
}

function getRating(score) {
  if (score >= 85) return { label: 'Very Strong', color: 'var(--great)' };
  if (score >= 70) return { label: 'Strong', color: 'var(--good)' };
  if (score >= 45) return { label: 'Medium', color: 'var(--warning)' };
  if (score > 0) return { label: 'Weak', color: 'var(--danger)' };
  return { label: 'Waiting', color: 'var(--danger)' };
}

function buildAnalysis(value) {
  const hasUppercase = /[A-Z]/.test(value);
  const hasLowercase = /[a-z]/.test(value);
  const hasNumber = /\d/.test(value);
  const hasSymbol = /[^A-Za-z0-9\s]/.test(value);
  const hasWhitespace = /\s/.test(value);
  const dictionaryMatches = findDictionaryWords(value);
  const repeated = hasRepeatedCharacters(value);
  const sequential = hasSequentialCharacters(value);
  const keyboard = hasKeyboardPattern(value);
  const alternating = hasAlternatingPattern(value);
  const uniqueness = estimateUniqueness(value);
  const isCommon = commonPasswords.has(value.toLowerCase());

  const lengthScore = Math.min(30, Math.round((value.length / 16) * 30));
  const complexityScore = [hasUppercase, hasLowercase, hasNumber, hasSymbol].filter(Boolean).length * 5;
  const uniquenessScore = Math.round(Math.min(1, uniqueness / 0.7) * 20);
  let patternScore = 30;

  if (!value) patternScore = 0;
  if (repeated) patternScore -= 8;
  if (sequential) patternScore -= 8;
  if (keyboard) patternScore -= 8;
  if (alternating) patternScore -= 6;
  if (dictionaryMatches.length) patternScore -= 8;
  if (isCommon) patternScore = 0;

  const breakdown = [
    { label: 'Length', score: lengthScore, max: 30 },
    { label: 'Complexity', score: complexityScore, max: 20 },
    { label: 'Pattern Safety', score: Math.max(0, patternScore), max: 30 },
    { label: 'Uniqueness', score: uniquenessScore, max: 20 },
  ];

  const checks = [
    {
      label: 'At least 12 characters',
      passed: value.length >= 12,
      detail: value.length < 12 ? 'Too short' : 'Good length',
      suggestion: 'Too short: use at least 12 characters. Long passphrases are easier to remember and harder to crack.',
    },
    {
      label: 'Uses uppercase and lowercase letters',
      passed: hasUppercase && hasLowercase,
      detail: 'Missing letter variety',
      suggestion: 'Add both uppercase and lowercase letters to increase complexity.',
    },
    {
      label: 'Includes numbers',
      passed: hasNumber,
      detail: 'No number found',
      suggestion: 'Add numbers that are not simple sequences like 123.',
    },
    {
      label: 'Includes symbols',
      passed: hasSymbol,
      detail: 'No symbol found',
      suggestion: 'Add symbols such as !, #, $, @, or ?.',
    },
    {
      label: 'Not a common password',
      passed: value.length > 0 && !isCommon,
      detail: 'Uses a common password',
      suggestion: 'Uses a common password: avoid password, 123456, qwerty, admin, and welcome.',
    },
    {
      label: 'No dictionary words',
      passed: value.length > 0 && dictionaryMatches.length === 0,
      detail: dictionaryMatches.length ? `Uses common word: ${dictionaryMatches[0]}` : 'No common word found',
      suggestion: dictionaryMatches.length
        ? `Uses a common word: replace "${dictionaryMatches[0]}" or combine unrelated words with symbols.`
        : 'Avoid complete dictionary words unless they are part of a long passphrase.',
    },
    {
      label: 'No sequence such as abc or 123',
      passed: value.length > 0 && !sequential,
      detail: 'Contains a sequence',
      suggestion: 'Contains a sequence: avoid patterns like abc, 123, or 789.',
    },
    {
      label: 'No repeated characters',
      passed: value.length > 0 && !repeated,
      detail: 'Repeats the same character',
      suggestion: 'Repeats the same character: avoid aaa, 111, or similar repeated runs.',
    },
    {
      label: 'No keyboard pattern',
      passed: value.length > 0 && !keyboard && !alternating,
      detail: 'Contains keyboard or repeated pattern',
      suggestion: 'Avoid keyboard patterns like qwerty, asdf, 1q2w, or repeated chunks like ababab.',
    },
    {
      label: 'Unique character mix',
      passed: uniqueness >= 0.55,
      detail: 'Low uniqueness',
      suggestion: 'Use a wider mix of characters instead of reusing the same few characters.',
    },
    {
      label: 'No whitespace surprises',
      passed: !hasWhitespace,
      detail: 'Contains whitespace',
      suggestion: 'Remove accidental spaces unless you intentionally use a passphrase with spaces.',
    },
  ];

  const rawScore = breakdown.reduce((total, item) => total + item.score, 0);
  const entropy = calculateEntropy(value);
  let score = Math.max(0, Math.min(100, Math.round(rawScore)));

  if (entropy < 35) score = Math.min(score, 35);
  else if (entropy < 50) score = Math.min(score, 44);
  else if (entropy < 60) score = Math.min(score, 69);

  if (isCommon) score = Math.min(score, 25);
  const suggestions = checks
    .filter((check) => !check.passed)
    .map((check) => check.suggestion);

  return {
    checks,
    breakdown,
    score,
    entropy,
    suggestions,
  };
}

function renderList(element, items, emptyText, renderItem) {
  element.innerHTML = '';

  if (items.length === 0) {
    const item = document.createElement('li');
    item.textContent = emptyText;
    element.append(item);
    return;
  }

  items.forEach((entry) => {
    const item = document.createElement('li');
    renderItem(item, entry);
    element.append(item);
  });
}

function renderBreakdown(items) {
  breakdownList.innerHTML = '';

  items.forEach((item) => {
    const wrapper = document.createElement('div');
    wrapper.className = 'breakdown-item';

    const top = document.createElement('div');
    top.className = 'breakdown-item__top';
    top.innerHTML = `<span>${item.label}</span><strong>${item.score}/${item.max}</strong>`;

    const track = document.createElement('div');
    track.className = 'breakdown-track';

    const fill = document.createElement('div');
    fill.className = 'breakdown-fill';
    fill.style.width = `${(item.score / item.max) * 100}%`;

    track.append(fill);
    wrapper.append(top, track);
    breakdownList.append(wrapper);
  });
}

function getStoredHashes() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY)) || [];
  } catch {
    return [];
  }
}

function saveStoredHashes(hashes) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify([...new Set(hashes)]));
}

async function digestHex(algorithm, value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest(algorithm, bytes);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

async function updateReuseStatus(password) {
  if (!password) {
    currentPasswordHash = '';
    reuseLabel.textContent = 'Not checked';
    reuseLabel.style.color = 'var(--muted)';
    reuseHelp.textContent = 'Remember a password hash to warn about future reuse.';
    rememberPasswordButton.disabled = true;
    return;
  }

  currentPasswordHash = await digestHex('SHA-256', password);
  const storedHashes = getStoredHashes();
  const reused = storedHashes.includes(currentPasswordHash);

  reuseLabel.textContent = reused ? 'Reused' : 'New';
  reuseLabel.style.color = reused ? 'var(--danger)' : 'var(--good)';
  reuseHelp.textContent = reused
    ? 'This password matches a locally remembered hash. Choose a different password.'
    : 'This password has not been remembered in this browser.';
  rememberPasswordButton.disabled = reused;
}

async function updateBreachStatus(password) {
  if (breachController) {
    breachController.abort();
  }

  if (!password) {
    breachLabel.textContent = 'Not checked';
    breachLabel.style.color = 'var(--muted)';
    breachHelp.textContent = 'Uses Have I Been Pwned k-anonymity when online.';
    return;
  }

  breachController = new AbortController();
  breachLabel.textContent = 'Checking...';
  breachLabel.style.color = 'var(--warning)';
  breachHelp.textContent = 'Only a SHA-1 hash prefix is sent, not the password.';

  try {
    const sha1 = (await digestHex('SHA-1', password)).toUpperCase();
    const prefix = sha1.slice(0, 5);
    const suffix = sha1.slice(5);
    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      signal: breachController.signal,
    });

    if (!response.ok) {
      throw new Error('Breach service unavailable');
    }

    const resultText = await response.text();
    const match = resultText
      .split('\n')
      .map((line) => line.trim().split(':'))
      .find(([hashSuffix]) => hashSuffix === suffix);

    if (match) {
      breachLabel.textContent = 'Found in breaches';
      breachLabel.style.color = 'var(--danger)';
      breachHelp.textContent = `Seen ${Number(match[1]).toLocaleString()} times in known breach data. Do not use it.`;
      return;
    }

    breachLabel.textContent = 'Not found';
    breachLabel.style.color = 'var(--good)';
    breachHelp.textContent = 'This password was not found in the checked breach corpus.';
  } catch (error) {
    if (error.name === 'AbortError') {
      return;
    }

    breachLabel.textContent = 'Unavailable';
    breachLabel.style.color = 'var(--warning)';
    breachHelp.textContent = 'Could not reach breach service. Strength checks still work locally.';
  }
}

function updateTips(score, entropy) {
  const tips = [
    'A long passphrase is usually better than a short complex password.',
    'Avoid reusing passwords across websites, even if they look strong.',
    'Use a password manager so every account can have a unique password.',
  ];

  if (score < 70) tips.unshift('Improve the weakest breakdown category first for the fastest score gain.');
  if (entropy < 60 && entropy > 0) tips.unshift('Aim for at least 60 bits of entropy for stronger everyday protection.');

  renderList(tipsList, tips, 'Type a password to see learning tips.', (item, tip) => {
    item.textContent = tip;
  });
}

async function updateAnalyzer() {
  const password = passwordInput.value;
  const result = buildAnalysis(password);
  const rating = getRating(result.score);
  const entropy = Math.round(result.entropy * 10) / 10;

  scoreLabel.textContent = `${result.score}/100`;
  ratingLabel.textContent = rating.label;
  ratingLabel.style.color = rating.color;
  meterFill.style.width = `${result.score}%`;
  meterFill.style.background = rating.color;

  entropyLabel.textContent = `${entropy} bits`;
  entropyHelp.textContent = entropy >= 80
    ? 'Excellent entropy for most personal use.'
    : entropy >= 60
      ? 'Good entropy. Longer is still better.'
      : 'More length and variety will raise entropy.';
  crackTimeLabel.textContent = password ? formatCrackTime(result.entropy) : 'Waiting';

  renderBreakdown(result.breakdown);

  renderList(checksList, result.checks, 'Type a password to begin analysis.', (item, check) => {
    const dot = document.createElement('span');
    dot.className = `status-dot${check.passed ? ' pass' : ''}`;
    item.append(dot, check.label);
  });

  renderList(
    suggestionsList,
    result.suggestions,
    'This password meets the current strength checks.',
    (item, suggestion) => {
      item.textContent = suggestion;
    },
  );

  updateTips(result.score, result.entropy);

  if (!password) {
    currentAlternative = '';
    alternativeText.textContent = 'Type a password to generate a safer alternative.';
    copyAlternativeButton.disabled = true;
    await updateReuseStatus(password);
    await updateBreachStatus(password);
    return;
  }

  currentAlternative = buildPassphraseAlternative();
  alternativeText.textContent = currentAlternative;
  copyAlternativeButton.disabled = false;

  await updateReuseStatus(password);
  await updateBreachStatus(password);
}

passwordInput.addEventListener('input', () => {
  updateAnalyzer();
});

togglePasswordButton.addEventListener('click', () => {
  const isPasswordVisible = passwordInput.type === 'text';
  passwordInput.type = isPasswordVisible ? 'password' : 'text';
  togglePasswordButton.textContent = isPasswordVisible ? 'Show' : 'Hide';
  togglePasswordButton.setAttribute(
    'aria-label',
    isPasswordVisible ? 'Show password' : 'Hide password',
  );
});

copyAlternativeButton.addEventListener('click', async () => {
  if (!currentAlternative) return;

  await navigator.clipboard.writeText(currentAlternative);
  copyAlternativeButton.textContent = 'Copied';

  setTimeout(() => {
    copyAlternativeButton.textContent = 'Copy';
  }, 1200);
});

rememberPasswordButton.addEventListener('click', async () => {
  const password = passwordInput.value;
  if (!password) return;

  currentPasswordHash = await digestHex('SHA-256', password);
  const hashes = getStoredHashes();
  saveStoredHashes([...hashes, currentPasswordHash]);
  await updateReuseStatus(password);
  rememberPasswordButton.textContent = 'Remembered';

  setTimeout(() => {
    rememberPasswordButton.textContent = 'Remember Hash';
  }, 1200);
});

updateAnalyzer();






