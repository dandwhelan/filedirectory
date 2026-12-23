// Stand-in readers for tests of what docs/worker.js does with a reader's result: each "file" is the result
// itself, as JSON. The real readers in docs/evidence have tests of their own.
window.TRAWL_READERS = {};
for (const kind of ["registry", "evtx", "srum", "links"]) {
  window.TRAWL_READERS[kind] = function reader() {
    return { read: (bytes) => JSON.parse(new TextDecoder().decode(bytes)) };
  };
}
