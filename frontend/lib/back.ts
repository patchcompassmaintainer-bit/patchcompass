// Where to return after switching language or signing in. Only same-site paths are allowed.
// Browsers skip tabs and newlines in URLs ("/\t/evil.com" becomes "//evil.com"), so reject anything with control characters or backslashes
export function safeBack(back: string | null): string {
  return back && /^\/(?![/\\])/.test(back) && !/[\u0000-\u001f\u007f\\]/.test(back) ? back : "/";
}
