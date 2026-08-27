/* =========================================================
   CipherGauge — Password Strength Analyzer
   All logic runs client-side. Nothing is sent over a network.
   ========================================================= */

/* ---------------------------------------------------------
   1. STATIC DATA
   --------------------------------------------------------- */

const COMMON_PASSWORDS = new Set([
  "123456", "123456789", "qwerty", "password", "12345", "12345678",
  "111111", "1234567", "sunshine", "iloveyou", "admin", "welcome",
  "monkey", "login", "abc123", "starwars", "dragon", "passw0rd",
  "master", "hello", "freedom", "whatever", "qazwsx", "trustno1",
  "letmein", "football", "shadow", "michael", "jennifer", "hunter",
  "password1", "123123", "000000", "1q2w3e4r", "qwertyuiop", "111111111"
]);

const SEQUENTIAL_RUNS = [
  "abcdefghijklmnopqrstuvwxyz",
  "0123456789",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm"
];

const SPECIAL_CHARS_REGEX = /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]/;

const COMMON_BASE_WORDS = new Set([
  "password", "admin", "welcome", "letmein", "qwerty", "dragon",
  "monkey", "football", "master", "shadow", "sunshine", "princess",
  "iloveyou", "freedom", "whatever", "hunter", "login", "starwars",
  "michael", "jennifer", "trustno", "qazwsx", "abc"
]);

const LEET_MAP = { "@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t" };

/* ---------------------------------------------------------
   2. INDIVIDUAL CHECK FUNCTIONS
   --------------------------------------------------------- */

function hasMinLength(password, min = 12) {
  return password.length >= min;
}

function hasLowercase(password) {
  return /[a-z]/.test(password);
}

function hasUppercase(password) {
  return /[A-Z]/.test(password);
}

function hasNumber(password) {
  return /[0-9]/.test(password);
}

function hasSpecialChar(password) {
  return SPECIAL_CHARS_REGEX.test(password);
}

function hasRepeatedChars(password, runLength = 3) {
  const pattern = new RegExp(`(.)\\1{${runLength - 1},}`);
  return pattern.test(password);
}

function hasSequentialPattern(password, windowSize = 4) {
  const lower = password.toLowerCase();
  for (const run of SEQUENTIAL_RUNS) {
    const forward = run;
    const backward = run.split("").reverse().join("");
    for (const variant of [forward, backward]) {
      for (let i = 0; i <= variant.length - windowSize; i++) {
        const chunk = variant.slice(i, i + windowSize);
        if (lower.includes(chunk)) return true;
      }
    }
  }
  return false;
}

function isCommonPassword(password) {
  return COMMON_PASSWORDS.has(password.toLowerCase());
}

function stripTrailingDigitsAndSymbols(password) {
  return password.replace(/[\d!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]+$/, "");
}

function normalizeLeetSpeak(str) {
  return str
    .toLowerCase()
    .split("")
    .map((ch) => LEET_MAP[ch] || ch)
    .join("");
}

function isCommonPasswordVariant(password) {
  if (isCommonPassword(password)) return true;
  const core = stripTrailingDigitsAndSymbols(password);
  if (core.length === 0) return false;
  const normalizedCore = normalizeLeetSpeak(core);
  return COMMON_BASE_WORDS.has(normalizedCore);
}

function isOnlyOneCharacterClass(password) {
  const classes = [hasLowercase, hasUppercase, hasNumber, hasSpecialChar]
    .filter((fn) => fn(password)).length;
  return classes <= 1;
}

/* ---------------------------------------------------------
   3. SCORING METHODOLOGY
   --------------------------------------------------------- */

function scoreLength(length) {
  if (length >= 16) return 30;
  if (length >= 12) return 20;
  if (length >= 8) return 10;
  if (length >= 5) return 4;
  return 0;
}

function scoreEntropyBonus(entropyBits) {
  if (entropyBits >= 80) return 15;
  if (entropyBits >= 60) return 11;
  if (entropyBits >= 40) return 7;
  if (entropyBits >= 25) return 3;
  return 0;
}

function calculateEntropy(password) {
  if (password.length === 0) return 0;
  let poolSize = 0;
  if (hasLowercase(password)) poolSize += 26;
  if (hasUppercase(password)) poolSize += 26;
  if (hasNumber(password)) poolSize += 10;
  if (hasSpecialChar(password)) poolSize += 32;
  if (poolSize === 0) poolSize = 1;
  return password.length * Math.log2(poolSize);
}

function analyzePassword(password) {
  const checks = {
    length: hasMinLength(password),
    lowercase: hasLowercase(password),
    uppercase: hasUppercase(password),
    number: hasNumber(password),
    special: hasSpecialChar(password),
    repeats: !hasRepeatedChars(password),
    sequence: !hasSequentialPattern(password),
    common: !isCommonPasswordVariant(password)
  };

  const entropyBits = calculateEntropy(password);
  const reasons = [];
  const suggestions = [];
  let score = 0;

  const lengthPts = scoreLength(password.length);
  score += lengthPts;
  if (checks.length) {
    reasons.push(`+${lengthPts} pts: length is ${password.length} characters`);
  } else {
    suggestions.push("Use at least 12 characters — longer passwords are exponentially harder to crack.");
  }

  if (checks.lowercase) { score += 10; reasons.push("+10 pts: contains lowercase letters"); }
  else suggestions.push("Add lowercase letters (a–z).");

  if (checks.uppercase) { score += 10; reasons.push("+10 pts: contains uppercase letters"); }
  else suggestions.push("Add uppercase letters (A–Z).");

  if (checks.number) { score += 10; reasons.push("+10 pts: contains numbers"); }
  else suggestions.push("Add numbers (0–9).");

  if (checks.special) { score += 15; reasons.push("+15 pts: contains special characters"); }
  else suggestions.push("Add special characters, e.g. ! @ # $ % ^ &.");

  const classesUsed = [checks.lowercase, checks.uppercase, checks.number, checks.special]
    .filter(Boolean).length;
  if (classesUsed === 4) {
    score += 10;
    reasons.push("+10 pts: uses all four character types");
  }

  const entropyBonus = scoreEntropyBonus(entropyBits);
  score += entropyBonus;
  if (entropyBonus > 0) {
    reasons.push(`+${entropyBonus} pts: entropy bonus (${entropyBits.toFixed(1)} bits)`);
  }

  if (!checks.repeats) {
    score -= 20;
    reasons.push("-20 pts: contains a repeated character run (e.g. aaa, 111)");
    suggestions.push("Avoid repeating the same character multiple times in a row.");
  }

  if (!checks.sequence) {
    score -= 20;
    reasons.push("-20 pts: contains a predictable sequence (e.g. abcd, 1234, qwerty)");
    suggestions.push("Avoid predictable sequences like '1234' or 'qwerty'.");
  }

  if (isOnlyOneCharacterClass(password) && password.length > 0) {
    score -= 10;
    reasons.push("-10 pts: uses only one type of character");
    suggestions.push("Mix letters, numbers, and symbols instead of using only one type.");
  }

  let forcedCommon = false;
  if (!checks.common) {
    forcedCommon = true;
    reasons.push("Critical: this is a known common/breached password");
    suggestions.push("This password appears on common password lists — never use it.");
  }

  score = Math.max(0, Math.min(100, score));
  if (forcedCommon) score = Math.min(score, 10);

  const rating = classifyStrength(score);

  if (suggestions.length === 0) {
    suggestions.push("Great work — no issues detected.");
  }

  return { password, checks, score, rating, entropyBits, reasons, suggestions };
}

function classifyStrength(score) {
  if (score >= 70) return "STRONG";
  if (score >= 40) return "MEDIUM";
  return "WEAK";
}

/* ---------------------------------------------------------
   4. CRACK-TIME ESTIMATION
   --------------------------------------------------------- */

function estimateCrackTimeSeconds(entropyBits, guessesPerSecond) {
  const totalGuesses = Math.pow(2, entropyBits);
  const averageGuesses = totalGuesses / 2;
  return averageGuesses / guessesPerSecond;
}

function formatDuration(seconds) {
  if (!isFinite(seconds) || seconds < 0) return "—";
  if (seconds < 1) return "instantly";

  const units = [
    { label: "century", secs: 100 * 365.25 * 24 * 3600 },
    { label: "year", secs: 365.25 * 24 * 3600 },
    { label: "day", secs: 24 * 3600 },
    { label: "hour", secs: 3600 },
    { label: "minute", secs: 60 },
    { label: "second", secs: 1 }
  ];

  const centuries = seconds / units[0].secs;
  if (centuries > 1000) return "essentially uncrackable (>1000 centuries)";

  for (const unit of units) {
    const value = seconds / unit.secs;
    if (value >= 1) {
      const rounded = value >= 10 ? Math.round(value) : Math.round(value * 10) / 10;
      return `${rounded} ${unit.label}${rounded !== 1 ? "s" : ""}`;
    }
  }
  return "instantly";
}

/* ---------------------------------------------------------
   5. PASSWORD GENERATOR
   --------------------------------------------------------- */

const CHAR_SETS = {
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lower: "abcdefghijklmnopqrstuvwxyz",
  number: "0123456789",
  special: "!@#$%^&*()_+-=[]{};:,.<>?"
};

function secureRandomInt(max) {
  if (window.crypto && window.crypto.getRandomValues) {
    const array = new Uint32Array(1);
    window.crypto.getRandomValues(array);
    return array[0] % max;
  }
  return Math.floor(Math.random() * max);
}

function generatePassword({ length, useUpper, useLower, useNumber, useSpecial }) {
  let pool = "";
  const guaranteed = [];

  if (useUpper) { pool += CHAR_SETS.upper; guaranteed.push(randomChar(CHAR_SETS.upper)); }
  if (useLower) { pool += CHAR_SETS.lower; guaranteed.push(randomChar(CHAR_SETS.lower)); }
  if (useNumber) { pool += CHAR_SETS.number; guaranteed.push(randomChar(CHAR_SETS.number)); }
  if (useSpecial) { pool += CHAR_SETS.special; guaranteed.push(randomChar(CHAR_SETS.special)); }

  if (pool === "") return "";

  const remainingLength = Math.max(0, length - guaranteed.length);
  const passwordChars = [...guaranteed];

  for (let i = 0; i < remainingLength; i++) {
    passwordChars.push(randomChar(pool));
  }

  return shuffleArray(passwordChars).join("").slice(0, length);
}

function randomChar(charset) {
  return charset[secureRandomInt(charset.length)];
}

function shuffleArray(array) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [array[i], array[j]] = [array[j], array[i]];
  }
  return array;
}

/* ---------------------------------------------------------
   6. DOM WIRING
   --------------------------------------------------------- */

const passwordInput = document.getElementById("password-input");
const toggleVisibilityBtn = document.getElementById("toggle-visibility");
const eyeOpen = document.getElementById("eye-open");
const eyeClosed = document.getElementById("eye-closed");
const analyzeBtn = document.getElementById("analyze-btn");
const emptyState = document.getElementById("empty-state");
const resultsPanel = document.getElementById("results");

const scoreValueEl = document.getElementById("score-value");
const ratingLabelEl = document.getElementById("rating-label");
const gaugeFillEl = document.getElementById("gauge-fill");
const entropyValueEl = document.getElementById("entropy-value");
const crackOfflineEl = document.getElementById("crack-offline");
const crackOnlineEl = document.getElementById("crack-online");
const checklistEl = document.getElementById("checklist");
const suggestionsEl = document.getElementById("suggestions");

const GAUGE_ARC_LENGTH = 251.2;

function drawGaugeTicks() {
  const ticksGroup = document.getElementById("gauge-ticks");
  if (!ticksGroup) return;
  const centerX = 100, centerY = 110, outerR = 84, innerR = 76;
  const tickCount = 11;

  for (let i = 0; i < tickCount; i++) {
    const angle = Math.PI - (Math.PI * i) / (tickCount - 1);
    const x1 = centerX + innerR * Math.cos(angle);
    const y1 = centerY - innerR * Math.sin(angle);
    const x2 = centerX + outerR * Math.cos(angle);
    const y2 = centerY - outerR * Math.sin(angle);
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", x1.toFixed(1));
    line.setAttribute("y1", y1.toFixed(1));
    line.setAttribute("x2", x2.toFixed(1));
    line.setAttribute("y2", y2.toFixed(1));
    line.setAttribute("class", "gauge__tick");
    ticksGroup.appendChild(line);
  }
}
drawGaugeTicks();

function ratingColor(rating) {
  if (rating === "STRONG") return "var(--accent-cipher, #10b981)";
  if (rating === "MEDIUM") return "var(--accent-warn, #f59e0b)";
  return "var(--accent-danger, #ef4444)";
}

function renderResults(result) {
  emptyState.classList.add("hidden");
  resultsPanel.classList.remove("hidden");

  scoreValueEl.textContent = result.score;
  ratingLabelEl.textContent = result.rating;
  const color = ratingColor(result.rating);
  ratingLabelEl.style.color = color;
  gaugeFillEl.style.stroke = color;
  const offset = GAUGE_ARC_LENGTH - (GAUGE_ARC_LENGTH * result.score) / 100;
  gaugeFillEl.style.strokeDashoffset = offset;

  entropyValueEl.textContent = `${result.entropyBits.toFixed(1)} bits`;
  const offlineSeconds = estimateCrackTimeSeconds(result.entropyBits, 1e10);
  const onlineSeconds = estimateCrackTimeSeconds(result.entropyBits, 100);
  crackOfflineEl.textContent = formatDuration(offlineSeconds);
  crackOnlineEl.textContent = formatDuration(onlineSeconds);

  const items = checklistEl.querySelectorAll(".checklist__item");
  items.forEach((item) => {
    const key = item.dataset.check;
    const passed = result.checks[key];
    item.classList.remove("checklist__item--pending", "checklist__item--pass", "checklist__item--fail");
    item.classList.add(passed ? "checklist__item--pass" : "checklist__item--fail");
    item.querySelector(".checklist__mark").textContent = passed ? "✓" : "✗";
  });

  suggestionsEl.innerHTML = "";
  result.suggestions.forEach((text) => {
    const li = document.createElement("li");
    li.textContent = text;
    suggestionsEl.appendChild(li);
  });
}

function handleAnalyzeClick() {
  const password = passwordInput.value;
  if (password.length === 0) {
    resultsPanel.classList.add("hidden");
    emptyState.classList.remove("hidden");
    emptyState.querySelector("p").textContent = "> error: password field is empty";
    return;
  }
  const result = analyzePassword(password);
  renderResults(result);
}

function handleToggleVisibility() {
  const isHidden = passwordInput.type === "password";
  passwordInput.type = isHidden ? "text" : "password";
  eyeOpen.style.display = isHidden ? "none" : "block";
  eyeClosed.style.display = isHidden ? "block" : "none";
  toggleVisibilityBtn.setAttribute("aria-pressed", String(isHidden));
  toggleVisibilityBtn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
}

let hasAnalyzedOnce = false;
analyzeBtn.addEventListener("click", () => {
  hasAnalyzedOnce = true;
  handleAnalyzeClick();
});
passwordInput.addEventListener("input", () => {
  if (hasAnalyzedOnce) handleAnalyzeClick();
});
passwordInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    hasAnalyzedOnce = true;
    handleAnalyzeClick();
  }
});
toggleVisibilityBtn.addEventListener("click", handleToggleVisibility);

/* ---------- Generator wiring ---------- */

const lengthSlider = document.getElementById("length-slider");
const lengthDisplay = document.getElementById("length-display");
const optUpper = document.getElementById("opt-upper");
const optLower = document.getElementById("opt-lower");
const optNumber = document.getElementById("opt-number");
const optSpecial = document.getElementById("opt-special");
const generateBtn = document.getElementById("generate-btn");
const generatedOutput = document.getElementById("generated-output");
const copyBtn = document.getElementById("copy-btn");
const copyFeedback = document.getElementById("copy-feedback");

lengthSlider.addEventListener("input", () => {
  lengthDisplay.textContent = lengthSlider.value;
});

generateBtn.addEventListener("click", () => {
  if (!optUpper.checked && !optLower.checked && !optNumber.checked && !optSpecial.checked) {
    generatedOutput.value = "Select at least one character type";
    return;
  }

  const password = generatePassword({
    length: parseInt(lengthSlider.value, 10),
    useUpper: optUpper.checked,
    useLower: optLower.checked,
    useNumber: optNumber.checked,
    useSpecial: optSpecial.checked
  });

  generatedOutput.value = password;
  copyFeedback.textContent = "";
});

copyBtn.addEventListener("click", async () => {
  const value = generatedOutput.value;
  if (!value || value.startsWith("Click Generate") || value.startsWith("Select at least")) return;

  try {
    await navigator.clipboard.writeText(value);
    copyFeedback.textContent = "Copied to clipboard";
  } catch (err) {
    generatedOutput.select();
    document.execCommand("copy");
    copyFeedback.textContent = "Copied to clipboard";
  }
  setTimeout(() => { copyFeedback.textContent = ""; }, 2000);
});