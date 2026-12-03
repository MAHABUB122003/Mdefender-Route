const LABELS = ["Too short", "Weak", "Fair", "Good", "Strong"];

export function scorePassword(password) {
  if (!password) return { score: 0, label: LABELS[0], missing: [] };

  const missing = [];
  if (password.length < 8) missing.push("8+ characters");
  if (!/[A-Za-z]/.test(password)) missing.push("a letter");
  if (!/\d/.test(password)) missing.push("a number");

  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;
  if (/(.)\1{2,}/.test(password)) score -= 1;

  const bounded = Math.max(0, Math.min(4, missing.length ? Math.min(score, 1) : score));
  return { score: bounded, label: LABELS[bounded], missing };
}
