import crypto from 'crypto';
import cors from 'cors';
import express from 'express';

const app = express();

// Khi chạy thật, thay '*' bằng domain web Builder của bạn (VD: 'https://ten-ban.github.io')
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';
app.use(cors({ origin: ALLOWED_ORIGIN }));
app.use(express.json({ limit: '2mb' }));

const {
  GITHUB_TOKEN,
  GH_OWNER,
  GH_REPO,
  GH_BRANCH = 'main',
  PORT = 3000
} = process.env;

// Quản lý các job đang chạy để hỗ trợ hủy từ client
const activeJobs = new Map();

// Chống spam theo IP (15 giây / 1 lần tạo web, tối đa 30 lần / giờ)
const ipCooldown = new Map();
const ipHourly = new Map();
const COOLDOWN_MS = 15_000;
const HOURLY_LIMIT = 30;
const HOUR_MS = 60 * 60 * 1000;

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length) return fwd.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function checkRateLimit(ip) {
  const now = Date.now();
  const last = ipCooldown.get(ip) || 0;
  if (now - last < COOLDOWN_MS) {
    const waitSec = Math.ceil((COOLDOWN_MS - (now - last)) / 1000);
    return { ok: false, error: `Chống spam: vui lòng đợi ${waitSec} giây nữa.` };
  }

  const list = (ipHourly.get(ip) || []).filter(t => now - t < HOUR_MS);
  if (list.length >= HOURLY_LIMIT) {
    return { ok: false, error: 'Bạn đã vượt giới hạn 30 trang/giờ. Vui lòng thử lại sau.' };
  }

  ipCooldown.set(ip, now);
  list.push(now);
  ipHourly.set(ip, list);
  return { ok: true };
}

function sanitizeSlug(input = '') {
  const cleaned = String(input)
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24);
  const suffix = crypto.randomBytes(3).toString('hex');
  return `${cleaned || 'site'}-${suffix}`;
}

// Chặn thẻ <script> tùy ý để giảm rủi ro XSS khi host chung tài khoản GitHub
function sanitizeHtml(html) {
  return String(html)
    .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
    .replace(/\son(?!click=)[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '');
}

app.get('/health', (_req, res) => {
  res.json({ ok: true, activeJobs: activeJobs.size });
});

app.post('/api/publish', async (req, res) => {
  if (!GITHUB_TOKEN || !GH_OWNER || !GH_REPO) {
    return res.status(500).json({ error: 'Server chưa cấu hình GITHUB_TOKEN / GH_OWNER / GH_REPO' });
  }

  const ip = getClientIp(req);
  const rate = checkRateLimit(ip);
  if (!rate.ok) return res.status(429).json({ error: rate.error });

  const { jobId, slug, html } = req.body || {};
  if (!jobId || typeof jobId !== 'string') {
    return res.status(400).json({ error: 'Thiếu jobId' });
  }
  if (typeof html !== 'string' || html.length < 20) {
    return res.status(400).json({ error: 'Nội dung HTML không hợp lệ' });
  }
  if (Buffer.byteLength(html, 'utf8') > 1_800_000) {
    return res.status(413).json({ error: 'Trang vượt quá giới hạn 1.8 MB (hãy dùng link YouTube/ảnh thay vì file lớn)' });
  }

  const controller = new AbortController();
  activeJobs.set(jobId, controller);

  try {
    const cleanHtml = sanitizeHtml(html);
    const siteId = sanitizeSlug(slug);
    const filePath = `sites/${siteId}/index.html`;
    const apiUrl = `https://api.github.com/repos/${GH_OWNER}/${GH_REPO}/contents/${filePath}`;

    const contentBase64 = Buffer.from(cleanHtml, 'utf8').toString('base64');
    const ghRes = await fetch(apiUrl, {
      method: 'PUT',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${GITHUB_TOKEN}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'User-Agent': 'mini-web-builder-server'
      },
      body: JSON.stringify({
        message: `Publish ${siteId}`,
        content: contentBase64,
        branch: GH_BRANCH
      })
    });

    if (!ghRes.ok) {
      const err = await ghRes.json().catch(() => ({}));
      return res.status(ghRes.status).json({ error: err.message || `GitHub API lỗi (${ghRes.status})` });
    }

    return res.json({
      ok: true,
      jobId,
      siteId,
      url: `https://${GH_OWNER}.github.io/${GH_REPO}/sites/${siteId}/`
    });
  } catch (err) {
    if (err.name === 'AbortError') {
      return res.status(499).json({ ok: false, cancelled: true, error: 'Đã hủy tạo web trên server.' });
    }
    return res.status(500).json({ error: err.message || 'Lỗi server nội bộ' });
  } finally {
    activeJobs.delete(jobId);
  }
});

app.post('/api/publish/cancel', (req, res) => {
  const { jobId } = req.body || {};
  const controller = activeJobs.get(jobId);
  if (!controller) {
    return res.json({ ok: true, found: false });
  }
  controller.abort();
  activeJobs.delete(jobId);
  return res.json({ ok: true, found: true, cancelled: true });
});

app.listen(PORT, () => {
  console.log(`Builder server running on port ${PORT}`);
});
