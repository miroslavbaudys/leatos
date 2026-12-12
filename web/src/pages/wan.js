// WAN page: PPPoE and static fields shown by mode.
import { $ } from "../lib/util.js";

export function pppoeVisibility() { $("pppoefields").hidden = $("wanmode").value !== "pppoe"; $("staticfields").hidden = $("wanmode").value !== "static"; }
$("wanmode").addEventListener("change", pppoeVisibility);
