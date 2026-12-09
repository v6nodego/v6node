export const MIN_PROXY_PASSWORD_LEN = 8;
export const MAX_PROXY_PASSWORD_LEN = 128;
export const MAX_PROXY_USERNAME_LEN = 64;

export interface PasswordCheckResult {
  minLen: boolean;
  maxLen: boolean;
  hasUpper: boolean;
  hasLower: boolean;
  hasDigit: boolean;
  noSpace: boolean;
  ok: boolean;
  error: string | null;
}

export function validateProxyUsername(raw: string): string | null {
  const u = raw.trim();
  if (!u) return 'Tên tài khoản proxy không được để trống';
  if (u.length > MAX_PROXY_USERNAME_LEN) {
    return `Tên tài khoản proxy tối đa ${MAX_PROXY_USERNAME_LEN} ký tự`;
  }
  if (/[\s\x00-\x1f\x7f]/.test(u)) {
    return 'Tên tài khoản proxy không được chứa khoảng trắng hoặc ký tự điều khiển';
  }
  if (u.includes(':') || u.includes('@')) {
    return "Tên tài khoản proxy không được chứa ký tự ':' hoặc '@'";
  }
  return null;
}

export function checkProxyPassword(pass: string): PasswordCheckResult {
  const minLen = pass.length >= MIN_PROXY_PASSWORD_LEN;
  const maxLen = pass.length <= MAX_PROXY_PASSWORD_LEN;
  const hasUpper = /[A-Z]/.test(pass);
  const hasLower = /[a-z]/.test(pass);
  const hasDigit = /[0-9]/.test(pass);
  const noSpace = pass.length > 0 && !/[\s\x00-\x1f\x7f]/.test(pass);
  const ok = minLen && maxLen && hasUpper && hasLower && hasDigit && noSpace;

  let error: string | null = null;
  if (!minLen) {
    error = `Mật khẩu phải có tối thiểu ${MIN_PROXY_PASSWORD_LEN} ký tự`;
  } else if (!maxLen) {
    error = `Mật khẩu tối đa ${MAX_PROXY_PASSWORD_LEN} ký tự`;
  } else if (!noSpace) {
    error = 'Mật khẩu không được chứa khoảng trắng hoặc ký tự điều khiển';
  } else if (!hasUpper || !hasLower || !hasDigit) {
    error = `Mật khẩu phải có tối thiểu ${MIN_PROXY_PASSWORD_LEN} ký tự, gồm chữ hoa (A-Z), chữ thường (a-z) và chữ số (0-9)`;
  }

  return { minLen, maxLen, hasUpper, hasLower, hasDigit, noSpace, ok, error };
}

export function generateStrongPassword(length = 12): string {
  const n = Math.max(length, MIN_PROXY_PASSWORD_LEN);
  const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const digit = '0123456789';
  const all = upper + lower + digit;

  const randInt = (max: number): number => {
    const buf = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / max) * max;
    let x = 0;
    do {
      crypto.getRandomValues(buf);
      x = buf[0];
    } while (x >= limit);
    return x % max;
  };

  const chars: string[] = [
    upper[randInt(upper.length)],
    lower[randInt(lower.length)],
    digit[randInt(digit.length)],
  ];
  for (let i = 3; i < n; i++) {
    chars.push(all[randInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}
