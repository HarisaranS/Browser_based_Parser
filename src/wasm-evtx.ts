type WasmParseFn = (data: Uint8Array) => string;

let wasmReady: Promise<WasmParseFn> | null = null;

function init(): Promise<WasmParseFn> {
  return (async () => {
    const mod = await import('./wasm-evtx/wasm_evtx.js');
    await mod.default();
    return mod.parse_evtx;
  })();
}

export function getWasmEvtxParser(): Promise<WasmParseFn> {
  if (!wasmReady) {
    wasmReady = init();
  }
  return wasmReady;
}
