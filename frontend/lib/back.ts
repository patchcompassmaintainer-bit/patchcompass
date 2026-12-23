// 言語の切り替え後に戻る先。同じサイト内のパスだけを許す。
// ブラウザは URL のタブや改行を読み飛ばすため ("/\t/evil.com" は "//evil.com" になる)、制御文字とバックスラッシュを含むものは拒む
export function safeBack(back: string | null): string {
  return back && /^\/(?![/\\])/.test(back) && !/[\u0000-\u001f\u007f\\]/.test(back) ? back : "/";
}
