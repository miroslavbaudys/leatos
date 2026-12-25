// Where each address was left, and whether the one shown now was come back to: an entry of the
// browser's history that is new has no number yet.
const tops = new Map<string, number>();
let shown: string = null, back = false, entries = 0;
/** Where the address shown now was left; one device or client that was newly opened: 0, unless the
 * browser's Back or Forward led there. To be called before anything moves or hides. */
export function lastTop(): number {
  if (location.hash !== shown) {
    if (shown !== null) tops.set(shown, window.scrollY);
    shown = location.hash;
    back = history.state?.entry !== undefined;
    if (!back) history.replaceState({ entry: ++entries }, "");
  }
  return !back && /\/(device|client)\//.test(shown) ? 0 : tops.get(shown) ?? 0;
}
