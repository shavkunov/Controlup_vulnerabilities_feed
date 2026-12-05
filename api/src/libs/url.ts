const TRACKING_PARAMS = /^(?:utm_.*|fbclid|gclid|mc_cid|mc_eid|ref_src)$/i;

// One spelling per page, so a link with tracking parameters or a trailing slash is not a second
// publication. A fragment that starts with "#/" or "#!" is a route of the page, not a place on it.
export const normalizeUrl = (value: string): string => {
  const url = new URL(value);
  url.hash = /^#[/!]/.test(url.hash) ? url.hash : '';
  for (const name of [...url.searchParams.keys()]) {
    if (TRACKING_PARAMS.test(name)) {
      url.searchParams.delete(name);
    }
  }
  url.pathname = url.pathname.replace(/\/+$/, '');
  return url.href;
};
