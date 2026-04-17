// api.lazy-mac.com/domain-intel — Domain intelligence: DNS, HTTPS, headers, registrar hints
export default {
  async fetch(request, env) {
    const CORS = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };
    if (request.method === "OPTIONS") return new Response(null, { headers: CORS });

    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/domain-intel\/?/, "") || "";
    const domain = url.searchParams.get("domain") || "";

    if (request.method === "GET" && !path && !domain) {
      return json({ name: "Domain Intel API", version: "1.0", endpoints: [
        { path: "/domain-intel?domain=example.com", method: "GET", desc: "Full domain intel report" },
        { path: "/domain-intel/dns?domain=example.com", method: "GET", desc: "DNS records (A, AAAA, MX, TXT, NS)" },
        { path: "/domain-intel/headers?domain=example.com", method: "GET", desc: "HTTP security headers check" },
      ]}, CORS);
    }

    const targetDomain = domain || url.searchParams.get("d") || "";
    if (!targetDomain && (path === "dns" || path === "headers" || path === "")) {
      return json({ error: "domain query parameter is required. Example: ?domain=example.com" }, CORS, 400);
    }

    const cleanDomain = targetDomain.replace(/^https?:\/\//, "").replace(/\/.*$/, "");

    if (path === "dns" || (!path && domain)) {
      const records = {};

      // Use Cloudflare DNS-over-HTTPS
      for (const type of ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]) {
        try {
          const dnsResp = await fetch(`https://cloudflare-dns.com/dns-query?name=${cleanDomain}&type=${type}`, {
            headers: { Accept: "application/dns-json" }
          });
          const dnsData = await dnsResp.json();
          if (dnsData.Answer) {
            records[type] = dnsData.Answer.map(r => ({ ttl: r.TTL, data: r.data }));
          } else {
            records[type] = [];
          }
        } catch (e) {
          records[type] = null;
        }
      }

      if (path === "dns") {
        return json({ ok: true, domain: cleanDomain, records }, CORS);
      }

      // headers check
      let headers_report = {};
      try {
        const siteResp = await fetch(`https://${cleanDomain}/`, {
          method: "HEAD",
          redirect: "follow",
          cf: { cacheTtl: 0 }
        });
        const security_headers = [
          "strict-transport-security",
          "content-security-policy",
          "x-frame-options",
          "x-content-type-options",
          "referrer-policy",
          "permissions-policy",
          "x-xss-protection",
        ];
        const found = {};
        const missing = [];
        for (const h of security_headers) {
          const val = siteResp.headers.get(h);
          if (val) found[h] = val;
          else missing.push(h);
        }
        headers_report = {
          status: siteResp.status,
          https: true,
          security_headers_present: Object.keys(found),
          security_headers_missing: missing,
          security_score: Math.round((Object.keys(found).length / security_headers.length) * 100),
        };
      } catch (e) {
        headers_report = { https: false, error: e.message };
      }

      return json({
        ok: true,
        domain: cleanDomain,
        dns: records,
        http: headers_report,
        checked_at: new Date().toISOString(),
      }, CORS);
    }

    if (path === "headers") {
      try {
        const siteResp = await fetch(`https://${cleanDomain}/`, {
          method: "HEAD",
          redirect: "follow",
        });
        const security_headers = [
          "strict-transport-security",
          "content-security-policy",
          "x-frame-options",
          "x-content-type-options",
          "referrer-policy",
          "permissions-policy",
        ];
        const found = {};
        const missing = [];
        for (const h of security_headers) {
          const val = siteResp.headers.get(h);
          if (val) found[h] = val;
          else missing.push(h);
        }
        return json({
          ok: true,
          domain: cleanDomain,
          https: true,
          status: siteResp.status,
          present: found,
          missing,
          score: Math.round((Object.keys(found).length / security_headers.length) * 100),
        }, CORS);
      } catch (e) {
        return json({ ok: false, domain: cleanDomain, https: false, error: e.message }, CORS);
      }
    }

    return json({ error: "Not found", available: ["/?domain=", "/dns?domain=", "/headers?domain="] }, CORS, 404);
  }
};

function json(data, cors = {}, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json", ...cors }
  });
}
