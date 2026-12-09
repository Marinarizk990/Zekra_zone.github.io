import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  Category,
  Collection,
  ContactMessage,
  Coupon,
  Occasion,
  Order,
  OrderItem,
  OrderStatus,
  PersonalizationData,
  Product,
  Review,
  SavedAddress,
  WebsiteSettings,
} from './src/types.ts';
import {
  getDb,
  hashPassword,
  revokeSessionToken,
  safeCompareSecret,
  saveDb,
  signSessionToken,
  toPublicUser,
  UPLOADS_DIR,
  verifyPassword,
  verifySessionToken,
  type SessionPayload,
} from './server/db.ts';

interface AuthenticatedRequest extends Request {
  authSession?: SessionPayload;
}

const VALID_ORDER_STATUSES: OrderStatus[] = [
  'pending',
  'confirmed',
  'preparing',
  'shipped',
  'delivered',
  'cancelled',
];

interface AuthResult {
  session: SessionPayload;
  viaCookie: boolean;
}

function parseCookies(req: Request): Record<string, string> {
  const raw = req.headers.cookie;
  if (!raw || typeof raw !== 'string') return {};
  const out: Record<string, string> = {};
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

function isRequestHttps(req: Request): boolean {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https';
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const parts = [
    `zekra_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'Max-Age=43200',
  ];
  if (isRequestHttps(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const parts = ['zekra_session=', 'Path=/', 'HttpOnly', 'Max-Age=0'];
  if (isRequestHttps(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function isSameOriginMutationAllowed(req: Request): boolean {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return true;
  }
  const hasXhrHeader = String(req.headers['x-requested-with'] || '').toLowerCase() === 'xmlhttprequest';
  const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
  if (origin && expectedHost) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      if (originHost === expectedHost) return true;
    } catch {
      return false;
    }
    return false;
  }
  const referer = typeof req.headers.referer === 'string' ? req.headers.referer : '';
  if (referer && expectedHost) {
    try {
      const refHost = new URL(referer).host.toLowerCase();
      if (refHost === expectedHost) return true;
    } catch {
      return false;
    }
    return false;
  }
  return hasXhrHeader;
}

function extractAuth(req: Request): AuthResult | null {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    const token = header.slice('Bearer '.length).trim();
    if (token) {
      const session = verifySessionToken(token);
      if (session) return { session, viaCookie: false };
    }
  }
  const cookies = parseCookies(req);
  const cookieToken = cookies.zekra_session;
  if (cookieToken) {
    const session = verifySessionToken(cookieToken);
    if (session) return { session, viaCookie: true };
  }
  return null;
}

function extractBearer(req: Request): SessionPayload | null {
  const auth = extractAuth(req);
  if (!auth) return null;
  if (auth.viaCookie && !isSameOriginMutationAllowed(req)) {
    return null;
  }
  return auth.session;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const auth = extractAuth(req);
  if (!auth) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  if (auth.viaCookie && !isSameOriginMutationAllowed(req)) {
    res.status(403).json({ error: 'Cross-site request rejected' });
    return;
  }
  const session = auth.session;
  const db = getDb();
  if (session.isPasscodeAdmin) {
    const envPasscode = (process.env.ADMIN_PASSCODE || '').trim();
    if (!envPasscode) {
      res.status(401).json({ error: 'Session is no longer valid' });
      return;
    }
  } else {
    const user = db.users.find((u) => u.id === session.uid);
    if (!user) {
      res.status(401).json({ error: 'Account not found or session expired' });
      return;
    }
  }
  req.authSession = session;
  next();
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const auth = extractAuth(req);
  if (!auth) {
    res.status(401).json({ error: 'Administrator authentication required' });
    return;
  }
  if (auth.viaCookie && !isSameOriginMutationAllowed(req)) {
    res.status(403).json({ error: 'Cross-site request rejected' });
    return;
  }
  const session = auth.session;
  const db = getDb();
  if (session.isPasscodeAdmin) {
    const envPasscode = (process.env.ADMIN_PASSCODE || '').trim();
    if (!envPasscode || session.role !== 'admin') {
      res.status(403).json({ error: 'Administrator access required' });
      return;
    }
  } else {
    const dbUser = db.users.find((u) => u.id === session.uid);
    if (!dbUser || dbUser.role !== 'admin' || session.role !== 'admin') {
      res.status(403).json({ error: 'Administrator access required' });
      return;
    }
  }
  req.authSession = session;
  next();
}

function sanitizeOrderForCustomer(order: Order): Order {
  const customerEmail = order.customer.email.toLowerCase();
  return {
    ...order,
    adminNotes: '',
    statusHistory: order.statusHistory.map((entry) => ({
      ...entry,
      updatedBy:
        entry.updatedBy.toLowerCase() === customerEmail ? 'Customer' : 'Zekra Zone Team',
    })),
  };
}

function cleanStr(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

function cleanPositiveNum(val: unknown, fallback = 0): number {
  const n = typeof val === 'number' ? val : Number(val);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return n;
}

function slugify(text: string): string {
  const base = text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  return base || `item-${Date.now()}`;
}

function isSafeImageSrc(src: string): boolean {
  if (!src) return false;
  if (src.startsWith('/src/assets/') || src.startsWith('/assets/') || src.startsWith('/uploads/')) {
    return true;
  }
  try {
    const parsed = new URL(src);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function validatePersonalization(
  product: Product,
  raw: unknown
): { ok: true; value?: PersonalizationData } | { ok: false; error: string } {
  if (!raw || typeof raw !== 'object') return { ok: true, value: undefined };
  const input = raw as Record<string, unknown>;
  if (!product.customizable) {
    return { ok: true, value: undefined };
  }
  const cfg = product.personalizationConfig;
  const result: PersonalizationData = {};

  if (cfg.allowName && typeof input.name === 'string' && input.name.trim()) {
    const name = input.name.trim();
    if (name.length > cfg.maxNameLength) {
      return { ok: false, error: `Personalization name exceeds ${cfg.maxNameLength} characters` };
    }
    result.name = name;
  }
  if (cfg.allowDate && typeof input.date === 'string' && input.date.trim()) {
    result.date = input.date.trim().slice(0, 40);
  }
  if (cfg.allowMessage && typeof input.message === 'string' && input.message.trim()) {
    const msg = input.message.trim();
    if (msg.length > cfg.maxMessageLength) {
      return { ok: false, error: `Personalization message exceeds ${cfg.maxMessageLength} characters` };
    }
    result.message = msg;
  }
  if (typeof input.selectedOption === 'string' && input.selectedOption.trim()) {
    result.selectedOption = input.selectedOption.trim().slice(0, 120);
  }
  if (typeof input.photoDataUrl === 'string' && input.photoDataUrl.trim()) {
    if (!cfg.allowPhoto) {
      return { ok: false, error: `Photo personalization is not supported on ${product.nameEn}` };
    }
    const dataUrl = input.photoDataUrl.trim();
    const match = /^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl);
    if (!match) {
      return { ok: false, error: 'Invalid image format. Only JPEG, PNG, and WebP are accepted.' };
    }
    const approxBytes = Math.ceil((match[2].length * 3) / 4);
    const maxBytes = (cfg.maxPhotoSizeKb || 1200) * 1024;
    if (approxBytes > maxBytes) {
      return { ok: false, error: `Uploaded photo exceeds ${cfg.maxPhotoSizeKb} KB limit` };
    }
    result.photoDataUrl = dataUrl;
    if (typeof input.photoName === 'string') {
      result.photoName = input.photoName.trim().slice(0, 100);
    }
  }

  return { ok: true, value: Object.keys(result).length > 0 ? result : undefined };
}

function calculateCouponDiscount(
  coupon: Coupon,
  subtotal: number
): { valid: boolean; discountAmount: number; reason?: string } {
  if (!coupon.active) return { valid: false, discountAmount: 0, reason: 'Coupon is inactive' };
  if (coupon.expiresAt && new Date(coupon.expiresAt).getTime() < Date.now()) {
    return { valid: false, discountAmount: 0, reason: 'Coupon has expired' };
  }
  if (coupon.usageLimit > 0 && coupon.usedCount >= coupon.usageLimit) {
    return { valid: false, discountAmount: 0, reason: 'Coupon usage limit reached' };
  }
  if (subtotal < coupon.minOrderValue) {
    return {
      valid: false,
      discountAmount: 0,
      reason: `Minimum order value of EGP ${coupon.minOrderValue} required`,
    };
  }
  let discount =
    coupon.type === 'percentage'
      ? Math.round((subtotal * Math.min(100, coupon.value)) / 100)
      : Math.round(coupon.value);
  discount = Math.max(0, Math.min(subtotal, discount));
  return { valid: true, discountAmount: discount };
}

function recalculateProductRating(productId: string): void {
  const db = getDb();
  const product = db.products.find((p) => p.id === productId);
  if (!product) return;
  const approved = db.reviews.filter((r) => r.productId === productId && r.approved);
  product.ratingCount = approved.length;
  product.ratingAvg =
    approved.length > 0
      ? Number((approved.reduce((sum, r) => sum + r.rating, 0) / approved.length).toFixed(1))
      : 0;
}

function isAllowedCustomerOrigin(origin: string): boolean {
  if (!origin) return false;
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    const host = parsed.hostname.toLowerCase();

    // Blogger hosted blogs & Blogger theme preview
    if (
      parsed.protocol === 'https:' &&
      (/^[a-z0-9-]+\.blogspot\.com$/.test(host) || host === 'www.blogger.com')
    ) {
      return true;
    }

    // Same-origin APP_URL or local dev preview
    const appUrl = (process.env.APP_URL || '').trim();
    if (appUrl) {
      try {
        if (new URL(appUrl).origin === parsed.origin) return true;
      } catch {
        // ignore invalid APP_URL
      }
    }
    if (
      parsed.protocol === 'http:' &&
      (host === 'localhost' || host === '127.0.0.1') &&
      parsed.port === '3000'
    ) {
      return true;
    }

    // Explicit comma-separated allowlist from ALLOWED_ORIGINS
    const configured = (process.env.ALLOWED_ORIGINS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    return configured.includes(parsed.origin);
  } catch {
    return false;
  }
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '4mb' }));

  // Global security headers & sensitive path protection (blocks direct reads of DB, server files, env)
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    const normalizedPath = decodeURIComponent(req.path || '').toLowerCase();
    const blockedPrefixes = [
      '/data',
      '/server',
      '/.env',
      '/.git',
      '/package.json',
      '/package-lock.json',
      '/bun.lock',
      '/tsconfig.json',
      '/vite.config.ts',
      '/metadata.json',
      '/walkthrough.md',
      '/zekra-zone-blogger-theme.xml',
    ];
    if (
      blockedPrefixes.some((p) => normalizedPath === p || normalizedPath.startsWith(p + '/')) ||
      normalizedPath.includes('zekra-db') ||
      normalizedPath.endsWith('.env') ||
      normalizedPath.endsWith('.sqlite') ||
      normalizedPath.endsWith('.db')
    ) {
      res.status(403).json({ error: 'Access denied' });
      return;
    }

    if (normalizedPath.startsWith('/api/admin') || normalizedPath.startsWith('/api/account') || normalizedPath === '/zekra-zone/admin.html' || normalizedPath === '/zekra-zone/admin-login.html') {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    }

    // Scoped CORS for external Blogger storefront origins (never applied to /api/admin/*)
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    const isAdminEndpoint = normalizedPath.startsWith('/api/admin');
    const isPublicOrCustomerEndpoint =
      normalizedPath.startsWith('/api/') && !isAdminEndpoint;
    const isMediaAsset =
      normalizedPath.startsWith('/assets/') ||
      normalizedPath.startsWith('/src/assets/images/') ||
      normalizedPath.startsWith('/blogger/') ||
      normalizedPath.startsWith('/uploads/');

    if (origin && !isAdminEndpoint && (isPublicOrCustomerEndpoint || isMediaAsset)) {
      if (isAllowedCustomerOrigin(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With');
        res.setHeader('Access-Control-Max-Age', '86400');
      }
      if (req.method === 'OPTIONS') {
        res.status(isAllowedCustomerOrigin(origin) ? 204 : 403).end();
        return;
      }
    } else if (req.method === 'OPTIONS' && isAdminEndpoint) {
      res.status(403).end();
      return;
    }

    next();
  });

  // Explicitly serve public/assets, public/blogger, and src/assets/images in both dev and production for external Blogger themes
  const publicAssetsDir = path.resolve(process.cwd(), 'public', 'assets');
  if (fs.existsSync(publicAssetsDir)) {
    app.use('/assets', express.static(publicAssetsDir, { maxAge: '7d' }));
  }
  const publicBloggerDir = path.resolve(process.cwd(), 'public', 'blogger');
  if (fs.existsSync(publicBloggerDir)) {
    app.use('/blogger', express.static(publicBloggerDir, { maxAge: '1h' }));
  }
  const srcImagesDir = path.resolve(process.cwd(), 'src', 'assets', 'images');
  if (fs.existsSync(srcImagesDir)) {
    app.use('/src/assets/images', express.static(srcImagesDir, { maxAge: '7d' }));
  }

  // Serve uploaded storefront media safely (isolated from data/zekra-db.json)
  app.get('/uploads/:filename', (req: Request, res: Response) => {
    const filename = path.basename(cleanStr(req.params.filename, 140));
    if (!filename || !/^[a-zA-Z0-9._-]+\.(png|jpeg|jpg|webp)$/.test(filename)) {
      res.status(400).end();
      return;
    }
    const target = path.resolve(UPLOADS_DIR, filename);
    if (!target.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(target)) {
      res.status(404).end();
      return;
    }
    res.setHeader('Content-Security-Policy', "default-src 'none'");
    res.sendFile(target);
  });

  // ── Public Storefront Data ──────────────────────────────────────────────
  app.get('/api/storefront', (_req: Request, res: Response) => {
    const db = getDb();
    res.json({
      settings: db.websiteSettings,
      categories: [...db.categories].sort((a, b) => a.sortOrder - b.sortOrder),
      collections: [...db.collections].sort((a, b) => a.sortOrder - b.sortOrder),
      occasions: [...db.occasions].sort((a, b) => a.sortOrder - b.sortOrder),
      products: db.products.filter((p) => p.available),
      reviews: db.reviews.filter((r) => r.approved),
    });
  });

  app.get('/api/products/:slug', (req: Request, res: Response) => {
    const db = getDb();
    const slug = cleanStr(req.params.slug, 120);
    const product = db.products.find((p) => p.slug === slug || p.id === slug);
    if (!product || !product.available) {
      res.status(404).json({ error: 'Product not found' });
      return;
    }
    const reviews = db.reviews.filter((r) => r.productId === product.id && r.approved);
    res.json({ product, reviews });
  });

  // ── Reviews ─────────────────────────────────────────────────────────────
  app.post('/api/reviews', (req: AuthenticatedRequest, res: Response) => {
    const session = extractBearer(req);
    const db = getDb();
    const productId = cleanStr(req.body?.productId, 80);
    const product = db.products.find((p) => p.id === productId);
    if (!product) {
      res.status(404).json({ error: 'Product not found' });
      return;
    }
    const customerName = cleanStr(req.body?.customerName, 80);
    const comment = cleanStr(req.body?.comment, 800);
    const rating = Math.round(cleanPositiveNum(req.body?.rating, 0));
    if (!customerName || !comment || rating < 1 || rating > 5) {
      res.status(400).json({ error: 'Name, rating (1-5), and review comment are required' });
      return;
    }
    const review: Review = {
      id: `rev-${crypto.randomUUID().slice(0, 8)}`,
      productId: product.id,
      productNameEn: product.nameEn,
      productNameAr: product.nameAr,
      userId: session?.uid || null,
      customerName,
      rating,
      comment,
      approved: false,
      createdAt: new Date().toISOString(),
    };
    db.reviews.unshift(review);
    saveDb(db);
    res.status(201).json({
      review,
      message: 'Review submitted and awaiting admin approval before publication.',
    });
  });

  // ── Newsletter & Contact ────────────────────────────────────────────────
  app.post('/api/newsletter', (req: Request, res: Response) => {
    const email = cleanStr(req.body?.email, 160).toLowerCase();
    const lang = req.body?.lang === 'ar' ? 'ar' : 'en';
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Valid email address is required' });
      return;
    }
    const db = getDb();
    const exists = db.newsletterSubscribers.some((s) => s.email === email);
    if (!exists) {
      db.newsletterSubscribers.unshift({
        id: `sub-${crypto.randomUUID().slice(0, 8)}`,
        email,
        lang,
        subscribedAt: new Date().toISOString(),
      });
      saveDb(db);
    }
    res.status(201).json({ subscribed: true });
  });

  app.post('/api/contact', (req: Request, res: Response) => {
    const name = cleanStr(req.body?.name, 100);
    const email = cleanStr(req.body?.email, 160);
    const phone = cleanStr(req.body?.phone, 40);
    const subject = cleanStr(req.body?.subject, 160);
    const message = cleanStr(req.body?.message, 2000);
    if (!name || !email || !message) {
      res.status(400).json({ error: 'Name, email, and message are required' });
      return;
    }
    const db = getDb();
    const entry: ContactMessage = {
      id: `msg-${crypto.randomUUID().slice(0, 8)}`,
      name,
      email,
      phone,
      subject: subject || 'General Inquiry',
      message,
      status: 'new',
      createdAt: new Date().toISOString(),
    };
    db.contactMessages.unshift(entry);
    saveDb(db);
    res.status(201).json({ ok: true, id: entry.id });
  });

  // ── Coupons Validation (Server-Side) ────────────────────────────────────
  app.post('/api/coupons/validate', (req: Request, res: Response) => {
    const code = cleanStr(req.body?.code, 40).toUpperCase();
    const itemsRaw = Array.isArray(req.body?.items) ? req.body.items : [];
    const db = getDb();

    let subtotal = 0;
    for (const item of itemsRaw) {
      const pid = cleanStr(item?.productId, 80);
      const qty = Math.floor(cleanPositiveNum(item?.quantity, 0));
      const prod = db.products.find((p) => p.id === pid && p.available);
      if (prod && qty > 0) {
        const unit = prod.salePrice !== null && prod.salePrice < prod.price ? prod.salePrice : prod.price;
        subtotal += unit * qty;
      }
    }

    const coupon = db.coupons.find((c) => c.code.toUpperCase() === code);
    if (!coupon) {
      res.status(404).json({ error: 'Invalid discount code' });
      return;
    }
    const calc = calculateCouponDiscount(coupon, subtotal);
    if (!calc.valid) {
      res.status(400).json({ error: calc.reason || 'Discount code cannot be applied' });
      return;
    }
    res.json({
      code: coupon.code,
      type: coupon.type,
      value: coupon.value,
      discountAmount: calc.discountAmount,
    });
  });

  // ── Orders Creation & Tracking ──────────────────────────────────────────
  app.post('/api/orders', (req: AuthenticatedRequest, res: Response) => {
    const session = extractBearer(req);
    const db = getDb();

    const paymentMethod = req.body?.paymentMethod;
    if (paymentMethod !== 'cod') {
      res.status(400).json({
        error:
          'Online payment gateway is not configured. Only Cash on Delivery is currently available.',
      });
      return;
    }

    const rawCustomer = req.body?.customer || {};
    const fullName = cleanStr(rawCustomer.fullName, 120);
    const phone = cleanStr(rawCustomer.phone, 40);
    const email = cleanStr(rawCustomer.email, 160);
    const governorate = cleanStr(rawCustomer.governorate, 80);
    const city = cleanStr(rawCustomer.city, 80);
    const address = cleanStr(rawCustomer.address, 300);
    const notes = cleanStr(rawCustomer.notes, 500);
    const preferredDelivery = cleanStr(rawCustomer.preferredDelivery, 120);

    if (!fullName || !phone || !email || !governorate || !city || !address) {
      res.status(400).json({ error: 'All required delivery fields must be completed' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Valid email address is required' });
      return;
    }

    const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];
    if (rawItems.length === 0) {
      res.status(400).json({ error: 'Your shopping bag is empty' });
      return;
    }

    const verifiedItems: OrderItem[] = [];
    const requestedCounts = new Map<string, number>();

    for (const rawItem of rawItems) {
      const productId = cleanStr(rawItem?.productId, 80);
      const quantity = Math.floor(cleanPositiveNum(rawItem?.quantity, 0));
      if (!productId || quantity < 1 || quantity > 50) {
        res.status(400).json({ error: 'Invalid item quantity in bag' });
        return;
      }
      const product = db.products.find((p) => p.id === productId);
      if (!product || !product.available) {
        res.status(400).json({ error: 'One or more products are no longer available' });
        return;
      }
      const totalForProduct = (requestedCounts.get(productId) || 0) + quantity;
      if (totalForProduct > product.stock) {
        res.status(400).json({
          error: `Insufficient stock for ${product.nameEn}. Available: ${product.stock}`,
        });
        return;
      }
      requestedCounts.set(productId, totalForProduct);

      const persCheck = validatePersonalization(product, rawItem?.personalization);
      if (persCheck.ok === false) {
        res.status(400).json({ error: persCheck.error });
        return;
      }

      const unitPrice =
        product.salePrice !== null && product.salePrice < product.price
          ? product.salePrice
          : product.price;

      verifiedItems.push({
        productId: product.id,
        slug: product.slug,
        nameEn: product.nameEn,
        nameAr: product.nameAr,
        image: product.images[0] || '',
        unitPrice,
        quantity,
        personalization: persCheck.value,
      });
    }

    const subtotal = verifiedItems.reduce((sum, item) => sum + item.unitPrice * item.quantity, 0);

    let discountCode: string | null = null;
    let discountAmount = 0;
    const rawCouponCode = cleanStr(req.body?.discountCode, 40).toUpperCase();
    let matchedCoupon: Coupon | undefined;
    if (rawCouponCode) {
      matchedCoupon = db.coupons.find((c) => c.code.toUpperCase() === rawCouponCode);
      if (!matchedCoupon) {
        res.status(400).json({ error: 'Invalid discount code' });
        return;
      }
      const calc = calculateCouponDiscount(matchedCoupon, subtotal);
      if (!calc.valid) {
        res.status(400).json({ error: calc.reason || 'Discount code cannot be applied' });
        return;
      }
      discountCode = matchedCoupon.code;
      discountAmount = calc.discountAmount;
    }

    const afterDiscount = Math.max(0, subtotal - discountAmount);
    const shippingFee =
      afterDiscount >= db.websiteSettings.freeShippingThreshold
        ? 0
        : db.websiteSettings.shippingFeeDefault;
    const total = afterDiscount + shippingFee;

    // Atomically deduct stock and update coupon usage
    for (const [productId, qty] of requestedCounts.entries()) {
      const product = db.products.find((p) => p.id === productId);
      if (product) {
        product.stock = Math.max(0, product.stock - qty);
        product.updatedAt = new Date().toISOString();
      }
    }
    if (matchedCoupon) {
      matchedCoupon.usedCount += 1;
    }

    const now = new Date();
    const datePart = now.toISOString().slice(0, 10).replace(/-/g, '');
    const suffix = crypto.randomBytes(2).toString('hex').toUpperCase();
    const orderNumber = `ZK-${datePart}-${suffix}`;

    const order: Order = {
      id: `ord-${crypto.randomUUID().slice(0, 10)}`,
      orderNumber,
      userId: session?.uid || null,
      customer: {
        fullName,
        phone,
        email,
        governorate,
        city,
        address,
        notes,
        preferredDelivery,
      },
      items: verifiedItems,
      subtotal,
      discountCode,
      discountAmount,
      shippingFee,
      total,
      paymentMethod: 'cod',
      paymentStatus: 'pending',
      status: 'pending',
      statusHistory: [
        {
          status: 'pending',
          note: 'Order placed via Cash on Delivery',
          timestamp: now.toISOString(),
          updatedBy: session?.email || email,
        },
      ],
      adminNotes: '',
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
    };

    db.orders.unshift(order);
    saveDb(db);
    res.status(201).json({ order });
  });

  app.get('/api/orders/track', (req: Request, res: Response) => {
    const orderNumber = cleanStr(req.query.orderNumber, 40).toUpperCase();
    const email = cleanStr(req.query.email, 160).toLowerCase();
    if (!orderNumber || !email) {
      res.status(400).json({ error: 'Order number and email are required' });
      return;
    }
    const db = getDb();
    const order = db.orders.find(
      (o) =>
        o.orderNumber.toUpperCase() === orderNumber &&
        o.customer.email.toLowerCase() === email
    );
    if (!order) {
      res.status(404).json({ error: 'No matching order found' });
      return;
    }
    res.json({
      order: sanitizeOrderForCustomer(order),
    });
  });

  // ── Customer Accounts ───────────────────────────────────────────────────
  app.post('/api/auth/register', (req: Request, res: Response) => {
    if (
      req.body?.role !== undefined ||
      req.body?.isAdmin !== undefined ||
      req.body?.permissions !== undefined
    ) {
      res.status(403).json({ error: 'Privileged account fields cannot be assigned via registration' });
      return;
    }
    const name = cleanStr(req.body?.name, 100);
    const email = cleanStr(req.body?.email, 160).toLowerCase();
    const phone = cleanStr(req.body?.phone, 40);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!name || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Valid name and email are required' });
      return;
    }
    if (password.length < 8 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 8 and 128 characters' });
      return;
    }

    const db = getDb();
    if (db.users.some((u) => u.email === email)) {
      res.status(409).json({ error: 'An account with this email already exists' });
      return;
    }

    const { hash, salt } = hashPassword(password);
    const now = new Date().toISOString();
    const newUser = {
      id: `usr-${crypto.randomUUID().slice(0, 10)}`,
      email,
      name,
      phone,
      passwordHash: hash,
      passwordSalt: salt,
      role: 'customer' as const,
      addresses: [],
      wishlist: [],
      createdAt: now,
      updatedAt: now,
    };
    db.users.push(newUser);
    saveDb(db);

    const token = signSessionToken({ uid: newUser.id, email: newUser.email, role: 'customer' });
    setSessionCookie(req, res, token);
    res.status(201).json({ token, user: toPublicUser(newUser) });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const email = cleanStr(req.body?.email, 160).toLowerCase();
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const db = getDb();
    const user = db.users.find((u) => u.email === email);
    if (!user || !verifyPassword(password, user.passwordHash, user.passwordSalt)) {
      res.status(401).json({ error: 'Invalid email or password' });
      return;
    }
    const token = signSessionToken({ uid: user.id, email: user.email, role: user.role });
    setSessionCookie(req, res, token);
    res.json({ token, user: toPublicUser(user) });
  });

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    const session = extractBearer(req);
    if (session) {
      revokeSessionToken(session.jti, session.exp);
    }
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  app.post('/api/auth/forgot-password', (req: Request, res: Response) => {
    const email = cleanStr(req.body?.email, 160).toLowerCase();
    const db = getDb();
    const user = db.users.find((u) => u.email === email);
    // Never allow or disclose password reset for admin accounts via customer recovery
    if (user && user.role === 'customer') {
      const code = String(crypto.randomInt(100000, 999999));
      user.resetCode = code;
      user.resetCodeExpiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
      saveDb(db);
    }
    res.json({
      ok: true,
      message:
        'If an eligible customer account matches that email, password recovery instructions will be delivered once an email provider is configured. Signed-in customers can change their password directly from Account Profile.',
    });
  });

  app.post('/api/auth/reset-password', (req: Request, res: Response) => {
    const email = cleanStr(req.body?.email, 160).toLowerCase();
    const code = cleanStr(req.body?.code, 12);
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
    if (newPassword.length < 8 || newPassword.length > 128) {
      res.status(400).json({ error: 'New password must be between 8 and 128 characters' });
      return;
    }
    const db = getDb();
    const user = db.users.find((u) => u.email === email);
    if (user && user.role === 'admin') {
      res.status(403).json({ error: 'Administrator passwords cannot be reset via customer recovery' });
      return;
    }
    if (
      !user ||
      !user.resetCode ||
      !user.resetCodeExpiresAt ||
      new Date(user.resetCodeExpiresAt).getTime() < Date.now() ||
      !safeCompareSecret(user.resetCode, code)
    ) {
      res.status(400).json({ error: 'Invalid or expired verification code' });
      return;
    }
    const { hash, salt } = hashPassword(newPassword);
    user.passwordHash = hash;
    user.passwordSalt = salt;
    user.resetCode = null;
    user.resetCodeExpiresAt = null;
    user.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json({ ok: true });
  });

  app.get('/api/account/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const session = req.authSession!;
    const user = db.users.find((u) => u.id === session.uid);
    if (!user) {
      if (session.role === 'admin' && session.isPasscodeAdmin) {
        res.json({
          user: {
            id: session.uid,
            email: session.email,
            name: 'Zekra Zone Admin',
            phone: '',
            role: 'admin',
            addresses: [],
            wishlist: [],
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
          },
          orders: [],
        });
        return;
      }
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    const orders = db.orders
      .filter((o) => o.userId === user.id)
      .map(sanitizeOrderForCustomer);
    res.json({ user: toPublicUser(user), orders });
  });

  app.put('/api/account/profile', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (
      req.body?.role !== undefined ||
      req.body?.isAdmin !== undefined ||
      req.body?.permissions !== undefined
    ) {
      res.status(403).json({ error: 'Account role and permissions cannot be modified by users' });
      return;
    }
    const db = getDb();
    const user = db.users.find((u) => u.id === req.authSession!.uid);
    if (!user) {
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    const name = cleanStr(req.body?.name, 100);
    const phone = cleanStr(req.body?.phone, 40);
    if (name) user.name = name;
    user.phone = phone;
    user.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json({ user: toPublicUser(user) });
  });

  app.put('/api/account/password', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const currentPassword =
      typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
    if (newPassword.length < 8 || newPassword.length > 128) {
      res.status(400).json({ error: 'New password must be between 8 and 128 characters' });
      return;
    }
    const db = getDb();
    const user = db.users.find((u) => u.id === req.authSession!.uid);
    if (!user || !verifyPassword(currentPassword, user.passwordHash, user.passwordSalt)) {
      res.status(401).json({ error: 'Current password is incorrect' });
      return;
    }
    const { hash, salt } = hashPassword(newPassword);
    user.passwordHash = hash;
    user.passwordSalt = salt;
    user.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json({ ok: true });
  });

  app.put('/api/account/addresses', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const user = db.users.find((u) => u.id === req.authSession!.uid);
    if (!user) {
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    const rawList = Array.isArray(req.body?.addresses) ? req.body.addresses.slice(0, 10) : [];
    const addresses: SavedAddress[] = rawList.map((a: Record<string, unknown>) => ({
      id: cleanStr(a.id, 40) || `addr-${crypto.randomUUID().slice(0, 8)}`,
      label: cleanStr(a.label, 50) || 'Home',
      fullName: cleanStr(a.fullName, 120),
      phone: cleanStr(a.phone, 40),
      governorate: cleanStr(a.governorate, 80),
      city: cleanStr(a.city, 80),
      address: cleanStr(a.address, 300),
      isDefault: Boolean(a.isDefault),
    }));
    user.addresses = addresses;
    user.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json({ user: toPublicUser(user) });
  });

  app.post('/api/account/wishlist/toggle', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const user = db.users.find((u) => u.id === req.authSession!.uid);
    if (!user) {
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    const productId = cleanStr(req.body?.productId, 80);
    if (!db.products.some((p) => p.id === productId)) {
      res.status(404).json({ error: 'Product not found' });
      return;
    }
    if (user.wishlist.includes(productId)) {
      user.wishlist = user.wishlist.filter((id) => id !== productId);
    } else {
      user.wishlist.push(productId);
    }
    user.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json({ wishlist: user.wishlist });
  });

  // ── Admin Authentication (No Public Admin Registration) ─────────────────
  app.post('/api/admin/bootstrap', (_req: Request, res: Response) => {
    res.status(403).json({ error: 'Public administrator registration is disabled' });
  });

  app.post('/api/admin/login', (req: Request, res: Response) => {
    const db = getDb();
    const email = cleanStr(req.body?.email, 160).toLowerCase();
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const envPasscode = (process.env.ADMIN_PASSCODE || '').trim();

    if (envPasscode && safeCompareSecret(password, envPasscode)) {
      const token = signSessionToken({
        uid: 'admin-env',
        email: email || 'admin@zekrazone.local',
        role: 'admin',
        isPasscodeAdmin: true,
      });
      setSessionCookie(req, res, token);
      res.json({
        token,
        user: {
          id: 'admin-env',
          email: email || 'admin@zekrazone.local',
          name: 'Zekra Zone Admin',
          phone: '',
          role: 'admin',
          addresses: [],
          wishlist: [],
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      });
      return;
    }

    if (
      db.adminBootstrap.claimed &&
      db.adminBootstrap.passwordHash &&
      db.adminBootstrap.passwordSalt &&
      (!db.adminBootstrap.adminEmail || email === db.adminBootstrap.adminEmail) &&
      verifyPassword(password, db.adminBootstrap.passwordHash, db.adminBootstrap.passwordSalt)
    ) {
      const user = db.users.find((u) => u.email === db.adminBootstrap.adminEmail);
      const uid = user?.id || 'admin-bootstrap';
      const token = signSessionToken({
        uid,
        email: db.adminBootstrap.adminEmail || email,
        role: 'admin',
      });
      setSessionCookie(req, res, token);
      res.json({
        token,
        user: user
          ? toPublicUser(user)
          : {
              id: uid,
              email: db.adminBootstrap.adminEmail || email,
              name: db.adminBootstrap.adminName || 'Zekra Zone Admin',
              phone: '',
              role: 'admin',
              addresses: [],
              wishlist: [],
              createdAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
            },
      });
      return;
    }

    const adminUser = db.users.find((u) => u.email === email && u.role === 'admin');
    if (adminUser && verifyPassword(password, adminUser.passwordHash, adminUser.passwordSalt)) {
      const token = signSessionToken({
        uid: adminUser.id,
        email: adminUser.email,
        role: 'admin',
      });
      setSessionCookie(req, res, token);
      res.json({ token, user: toPublicUser(adminUser) });
      return;
    }

    res.status(401).json({ error: 'Invalid administrator credentials' });
  });

  // ── Admin Dashboard Endpoints ───────────────────────────────────────────
  app.get('/api/admin/overview', requireAdmin, (_req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const orders = db.orders;
    const totalRevenue = orders
      .filter((o) => o.status !== 'cancelled')
      .reduce((sum, o) => sum + o.total, 0);
    const pendingOrders = orders.filter((o) => o.status === 'pending').length;
    const completedOrders = orders.filter((o) => o.status === 'delivered').length;
    const cancelledOrders = orders.filter((o) => o.status === 'cancelled').length;
    const lowStockProducts = db.products.filter((p) => p.stock <= 5);

    res.json({
      metrics: {
        totalOrders: orders.length,
        totalRevenue,
        pendingOrders,
        completedOrders,
        cancelledOrders,
        totalCustomers: db.users.filter((u) => u.role === 'customer').length,
        lowStockCount: lowStockProducts.length,
      },
      lowStockProducts,
      recentOrders: orders.slice(0, 8),
      products: db.products,
      categories: db.categories,
      collections: db.collections,
      occasions: db.occasions,
      orders: db.orders,
      coupons: db.coupons,
      reviews: db.reviews,
      customers: db.users.map((u) => {
        const custOrders = orders.filter(
          (o) => o.userId === u.id || o.customer.email.toLowerCase() === u.email
        );
        return {
          ...toPublicUser(u),
          orderCount: custOrders.length,
          totalSpent: custOrders
            .filter((o) => o.status !== 'cancelled')
            .reduce((s, o) => s + o.total, 0),
        };
      }),
      settings: db.websiteSettings,
      newsletterSubscribers: db.newsletterSubscribers,
      contactMessages: db.contactMessages,
    });
  });

  app.post('/api/admin/upload', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const dataUrl = typeof req.body?.dataUrl === 'string' ? req.body.dataUrl.trim() : '';
    const match = /^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl);
    if (!match) {
      res.status(400).json({ error: 'Only JPEG, PNG, and WebP images up to 2MB are supported' });
      return;
    }
    const buffer = Buffer.from(match[2], 'base64');
    if (buffer.length > 2 * 1024 * 1024) {
      res.status(400).json({ error: 'Image size exceeds 2MB limit' });
      return;
    }
    const ext = match[1] === 'jpg' ? 'jpeg' : match[1];
    const filename = `${crypto.randomUUID()}.${ext}`;
    const target = path.resolve(UPLOADS_DIR, filename);
    if (!target.startsWith(UPLOADS_DIR + path.sep)) {
      res.status(400).json({ error: 'Invalid upload path' });
      return;
    }
    fs.writeFileSync(target, buffer);
    res.status(201).json({ url: `/uploads/${filename}` });
  });

  // Products CRUD
  app.post('/api/admin/products', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const b = req.body || {};
    const nameEn = cleanStr(b.nameEn, 140);
    const nameAr = cleanStr(b.nameAr, 140);
    if (!nameEn || !nameAr) {
      res.status(400).json({ error: 'Product name in both English and Arabic is required' });
      return;
    }
    const price = cleanPositiveNum(b.price, 0);
    const salePrice = b.salePrice !== null && b.salePrice !== '' && b.salePrice !== undefined
      ? cleanPositiveNum(b.salePrice, 0)
      : null;
    const stock = Math.floor(cleanPositiveNum(b.stock, 0));
    const images = Array.isArray(b.images)
      ? b.images.map((s: unknown) => cleanStr(s, 500)).filter(isSafeImageSrc)
      : [];

    const now = new Date().toISOString();
    const product: Product = {
      id: `prod-${crypto.randomUUID().slice(0, 8)}`,
      slug: cleanStr(b.slug, 120) || slugify(nameEn),
      sku: cleanStr(b.sku, 40) || `ZK-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      nameEn,
      nameAr,
      descriptionEn: cleanStr(b.descriptionEn, 2000),
      descriptionAr: cleanStr(b.descriptionAr, 2000),
      price,
      salePrice,
      stock,
      categoryId: cleanStr(b.categoryId, 80) || db.categories[0]?.id || '',
      occasionIds: Array.isArray(b.occasionIds) ? b.occasionIds.map((x: unknown) => cleanStr(x, 80)) : [],
      collectionIds: Array.isArray(b.collectionIds) ? b.collectionIds.map((x: unknown) => cleanStr(x, 80)) : [],
      images,
      featured: Boolean(b.featured),
      bestSeller: Boolean(b.bestSeller),
      available: b.available !== false,
      customizable: Boolean(b.customizable),
      personalizationConfig: {
        allowName: Boolean(b.personalizationConfig?.allowName ?? true),
        allowDate: Boolean(b.personalizationConfig?.allowDate ?? true),
        allowMessage: Boolean(b.personalizationConfig?.allowMessage ?? true),
        allowPhoto: Boolean(b.personalizationConfig?.allowPhoto ?? false),
        maxNameLength: Math.floor(cleanPositiveNum(b.personalizationConfig?.maxNameLength, 30)) || 30,
        maxMessageLength: Math.floor(cleanPositiveNum(b.personalizationConfig?.maxMessageLength, 180)) || 180,
        maxPhotoSizeKb: Math.floor(cleanPositiveNum(b.personalizationConfig?.maxPhotoSizeKb, 1200)) || 1200,
      },
      specifications: Array.isArray(b.specifications) ? b.specifications.slice(0, 12) : [],
      ratingAvg: 0,
      ratingCount: 0,
      isSample: Boolean(b.isSample),
      createdAt: now,
      updatedAt: now,
    };

    db.products.unshift(product);
    saveDb(db);
    res.status(201).json({ product });
  });

  app.put('/api/admin/products/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const idx = db.products.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Product not found' });
      return;
    }
    const existing = db.products[idx];
    const b = req.body || {};
    const images = Array.isArray(b.images)
      ? b.images.map((s: unknown) => cleanStr(s, 500)).filter(isSafeImageSrc)
      : existing.images;

    const updated: Product = {
      ...existing,
      slug: cleanStr(b.slug, 120) || existing.slug,
      sku: cleanStr(b.sku, 40) || existing.sku,
      nameEn: cleanStr(b.nameEn, 140) || existing.nameEn,
      nameAr: cleanStr(b.nameAr, 140) || existing.nameAr,
      descriptionEn: b.descriptionEn !== undefined ? cleanStr(b.descriptionEn, 2000) : existing.descriptionEn,
      descriptionAr: b.descriptionAr !== undefined ? cleanStr(b.descriptionAr, 2000) : existing.descriptionAr,
      price: b.price !== undefined ? cleanPositiveNum(b.price, existing.price) : existing.price,
      salePrice:
        b.salePrice === null || b.salePrice === ''
          ? null
          : b.salePrice !== undefined
            ? cleanPositiveNum(b.salePrice, 0)
            : existing.salePrice,
      stock: b.stock !== undefined ? Math.floor(cleanPositiveNum(b.stock, existing.stock)) : existing.stock,
      categoryId: b.categoryId !== undefined ? cleanStr(b.categoryId, 80) : existing.categoryId,
      occasionIds: Array.isArray(b.occasionIds) ? b.occasionIds : existing.occasionIds,
      collectionIds: Array.isArray(b.collectionIds) ? b.collectionIds : existing.collectionIds,
      images,
      featured: b.featured !== undefined ? Boolean(b.featured) : existing.featured,
      bestSeller: b.bestSeller !== undefined ? Boolean(b.bestSeller) : existing.bestSeller,
      available: b.available !== undefined ? Boolean(b.available) : existing.available,
      customizable: b.customizable !== undefined ? Boolean(b.customizable) : existing.customizable,
      personalizationConfig: b.personalizationConfig
        ? {
            allowName: Boolean(b.personalizationConfig.allowName),
            allowDate: Boolean(b.personalizationConfig.allowDate),
            allowMessage: Boolean(b.personalizationConfig.allowMessage),
            allowPhoto: Boolean(b.personalizationConfig.allowPhoto),
            maxNameLength: Math.floor(cleanPositiveNum(b.personalizationConfig.maxNameLength, 30)) || 30,
            maxMessageLength: Math.floor(cleanPositiveNum(b.personalizationConfig.maxMessageLength, 180)) || 180,
            maxPhotoSizeKb: Math.floor(cleanPositiveNum(b.personalizationConfig.maxPhotoSizeKb, 1200)) || 1200,
          }
        : existing.personalizationConfig,
      specifications: Array.isArray(b.specifications) ? b.specifications.slice(0, 12) : existing.specifications,
      isSample: b.isSample !== undefined ? Boolean(b.isSample) : existing.isSample,
      updatedAt: new Date().toISOString(),
    };

    db.products[idx] = updated;
    saveDb(db);
    res.json({ product: updated });
  });

  app.delete('/api/admin/products/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    db.products = db.products.filter((p) => p.id !== req.params.id);
    saveDb(db);
    res.json({ ok: true });
  });

  // Categories, Collections, Occasions CRUD
  app.post('/api/admin/categories', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const b = req.body || {};
    const nameEn = cleanStr(b.nameEn, 100);
    const nameAr = cleanStr(b.nameAr, 100);
    if (!nameEn || !nameAr) {
      res.status(400).json({ error: 'Category name in EN and AR is required' });
      return;
    }
    const category: Category = {
      id: `cat-${crypto.randomUUID().slice(0, 8)}`,
      slug: cleanStr(b.slug, 100) || slugify(nameEn),
      nameEn,
      nameAr,
      descriptionEn: cleanStr(b.descriptionEn, 400),
      descriptionAr: cleanStr(b.descriptionAr, 400),
      image: isSafeImageSrc(cleanStr(b.image, 500)) ? cleanStr(b.image, 500) : '',
      sortOrder: Math.floor(cleanPositiveNum(b.sortOrder, db.categories.length + 1)),
    };
    db.categories.push(category);
    saveDb(db);
    res.status(201).json({ category });
  });

  app.put('/api/admin/categories/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const idx = db.categories.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Category not found' });
      return;
    }
    const b = req.body || {};
    const existing = db.categories[idx];
    db.categories[idx] = {
      ...existing,
      nameEn: cleanStr(b.nameEn, 100) || existing.nameEn,
      nameAr: cleanStr(b.nameAr, 100) || existing.nameAr,
      descriptionEn: b.descriptionEn !== undefined ? cleanStr(b.descriptionEn, 400) : existing.descriptionEn,
      descriptionAr: b.descriptionAr !== undefined ? cleanStr(b.descriptionAr, 400) : existing.descriptionAr,
      image: isSafeImageSrc(cleanStr(b.image, 500)) ? cleanStr(b.image, 500) : existing.image,
      sortOrder: b.sortOrder !== undefined ? Math.floor(cleanPositiveNum(b.sortOrder, existing.sortOrder)) : existing.sortOrder,
    };
    saveDb(db);
    res.json({ category: db.categories[idx] });
  });

  app.delete('/api/admin/categories/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    db.categories = db.categories.filter((c) => c.id !== req.params.id);
    saveDb(db);
    res.json({ ok: true });
  });

  app.post('/api/admin/collections', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const b = req.body || {};
    const nameEn = cleanStr(b.nameEn, 100);
    const nameAr = cleanStr(b.nameAr, 100);
    if (!nameEn || !nameAr) {
      res.status(400).json({ error: 'Collection name in EN and AR is required' });
      return;
    }
    const col: Collection = {
      id: `col-${crypto.randomUUID().slice(0, 8)}`,
      slug: cleanStr(b.slug, 100) || slugify(nameEn),
      nameEn,
      nameAr,
      descriptionEn: cleanStr(b.descriptionEn, 400),
      descriptionAr: cleanStr(b.descriptionAr, 400),
      image: isSafeImageSrc(cleanStr(b.image, 500)) ? cleanStr(b.image, 500) : '',
      featured: Boolean(b.featured ?? true),
      sortOrder: Math.floor(cleanPositiveNum(b.sortOrder, db.collections.length + 1)),
    };
    db.collections.push(col);
    saveDb(db);
    res.status(201).json({ collection: col });
  });

  app.put('/api/admin/collections/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const idx = db.collections.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Collection not found' });
      return;
    }
    const b = req.body || {};
    const existing = db.collections[idx];
    db.collections[idx] = {
      ...existing,
      nameEn: cleanStr(b.nameEn, 100) || existing.nameEn,
      nameAr: cleanStr(b.nameAr, 100) || existing.nameAr,
      descriptionEn: b.descriptionEn !== undefined ? cleanStr(b.descriptionEn, 400) : existing.descriptionEn,
      descriptionAr: b.descriptionAr !== undefined ? cleanStr(b.descriptionAr, 400) : existing.descriptionAr,
      image: isSafeImageSrc(cleanStr(b.image, 500)) ? cleanStr(b.image, 500) : existing.image,
      featured: b.featured !== undefined ? Boolean(b.featured) : existing.featured,
      sortOrder: b.sortOrder !== undefined ? Math.floor(cleanPositiveNum(b.sortOrder, existing.sortOrder)) : existing.sortOrder,
    };
    saveDb(db);
    res.json({ collection: db.collections[idx] });
  });

  app.delete('/api/admin/collections/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    db.collections = db.collections.filter((c) => c.id !== req.params.id);
    saveDb(db);
    res.json({ ok: true });
  });

  app.post('/api/admin/occasions', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const b = req.body || {};
    const nameEn = cleanStr(b.nameEn, 100);
    const nameAr = cleanStr(b.nameAr, 100);
    if (!nameEn || !nameAr) {
      res.status(400).json({ error: 'Occasion name in EN and AR is required' });
      return;
    }
    const occ: Occasion = {
      id: `occ-${crypto.randomUUID().slice(0, 8)}`,
      slug: cleanStr(b.slug, 100) || slugify(nameEn),
      nameEn,
      nameAr,
      descriptionEn: cleanStr(b.descriptionEn, 400),
      descriptionAr: cleanStr(b.descriptionAr, 400),
      image: isSafeImageSrc(cleanStr(b.image, 500)) ? cleanStr(b.image, 500) : '',
      sortOrder: Math.floor(cleanPositiveNum(b.sortOrder, db.occasions.length + 1)),
    };
    db.occasions.push(occ);
    saveDb(db);
    res.status(201).json({ occasion: occ });
  });

  app.put('/api/admin/occasions/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const idx = db.occasions.findIndex((o) => o.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Occasion not found' });
      return;
    }
    const b = req.body || {};
    const existing = db.occasions[idx];
    db.occasions[idx] = {
      ...existing,
      nameEn: cleanStr(b.nameEn, 100) || existing.nameEn,
      nameAr: cleanStr(b.nameAr, 100) || existing.nameAr,
      descriptionEn: b.descriptionEn !== undefined ? cleanStr(b.descriptionEn, 400) : existing.descriptionEn,
      descriptionAr: b.descriptionAr !== undefined ? cleanStr(b.descriptionAr, 400) : existing.descriptionAr,
      image: isSafeImageSrc(cleanStr(b.image, 500)) ? cleanStr(b.image, 500) : existing.image,
      sortOrder: b.sortOrder !== undefined ? Math.floor(cleanPositiveNum(b.sortOrder, existing.sortOrder)) : existing.sortOrder,
    };
    saveDb(db);
    res.json({ occasion: db.occasions[idx] });
  });

  app.delete('/api/admin/occasions/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    db.occasions = db.occasions.filter((o) => o.id !== req.params.id);
    saveDb(db);
    res.json({ ok: true });
  });

  // Orders Management
  app.put('/api/admin/orders/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const order = db.orders.find((o) => o.id === req.params.id);
    if (!order) {
      res.status(404).json({ error: 'Order not found' });
      return;
    }
    const nextStatus = req.body?.status as OrderStatus | undefined;
    const statusNote = cleanStr(req.body?.statusNote, 240);
    const adminNotes = req.body?.adminNotes !== undefined ? cleanStr(req.body.adminNotes, 1000) : order.adminNotes;

    if (nextStatus && VALID_ORDER_STATUSES.includes(nextStatus) && nextStatus !== order.status) {
      // If cancelling a non-cancelled order, restore stock
      if (nextStatus === 'cancelled' && order.status !== 'cancelled') {
        for (const item of order.items) {
          const prod = db.products.find((p) => p.id === item.productId);
          if (prod) {
            prod.stock += item.quantity;
          }
        }
      }
      order.status = nextStatus;
      order.statusHistory.push({
        status: nextStatus,
        note: statusNote || `Status updated to ${nextStatus}`,
        timestamp: new Date().toISOString(),
        updatedBy: 'Zekra Zone Admin',
      });
    }
    order.adminNotes = adminNotes;
    order.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json({ order });
  });

  // Coupons Management
  app.post('/api/admin/coupons', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const b = req.body || {};
    const code = cleanStr(b.code, 40).toUpperCase().replace(/[^A-Z0-9_-]/g, '');
    if (!code) {
      res.status(400).json({ error: 'Valid alphanumeric coupon code is required' });
      return;
    }
    if (db.coupons.some((c) => c.code.toUpperCase() === code)) {
      res.status(409).json({ error: 'Coupon code already exists' });
      return;
    }
    const coupon: Coupon = {
      id: `cpn-${crypto.randomUUID().slice(0, 8)}`,
      code,
      type: b.type === 'fixed' ? 'fixed' : 'percentage',
      value: cleanPositiveNum(b.value, 10),
      minOrderValue: cleanPositiveNum(b.minOrderValue, 0),
      expiresAt: cleanStr(b.expiresAt, 40) || '2027-12-31T23:59:59.000Z',
      usageLimit: Math.floor(cleanPositiveNum(b.usageLimit, 100)),
      usedCount: 0,
      active: b.active !== false,
      createdAt: new Date().toISOString(),
    };
    db.coupons.unshift(coupon);
    saveDb(db);
    res.status(201).json({ coupon });
  });

  app.put('/api/admin/coupons/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const coupon = db.coupons.find((c) => c.id === req.params.id);
    if (!coupon) {
      res.status(404).json({ error: 'Coupon not found' });
      return;
    }
    if (req.body?.active !== undefined) coupon.active = Boolean(req.body.active);
    if (req.body?.value !== undefined) coupon.value = cleanPositiveNum(req.body.value, coupon.value);
    if (req.body?.minOrderValue !== undefined) coupon.minOrderValue = cleanPositiveNum(req.body.minOrderValue, coupon.minOrderValue);
    if (req.body?.usageLimit !== undefined) coupon.usageLimit = Math.floor(cleanPositiveNum(req.body.usageLimit, coupon.usageLimit));
    if (req.body?.expiresAt !== undefined) coupon.expiresAt = cleanStr(req.body.expiresAt, 40) || coupon.expiresAt;
    saveDb(db);
    res.json({ coupon });
  });

  app.delete('/api/admin/coupons/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    db.coupons = db.coupons.filter((c) => c.id !== req.params.id);
    saveDb(db);
    res.json({ ok: true });
  });

  // Reviews Moderation
  app.put('/api/admin/reviews/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const review = db.reviews.find((r) => r.id === req.params.id);
    if (!review) {
      res.status(404).json({ error: 'Review not found' });
      return;
    }
    review.approved = Boolean(req.body?.approved);
    recalculateProductRating(review.productId);
    saveDb(db);
    res.json({ review });
  });

  app.delete('/api/admin/reviews/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const review = db.reviews.find((r) => r.id === req.params.id);
    db.reviews = db.reviews.filter((r) => r.id !== req.params.id);
    if (review) recalculateProductRating(review.productId);
    saveDb(db);
    res.json({ ok: true });
  });

  // Website Settings CMS
  app.put('/api/admin/settings', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const b = req.body || {};
    const cur = db.websiteSettings;
    const updated: WebsiteSettings = {
      announcementEn: b.announcementEn !== undefined ? cleanStr(b.announcementEn, 300) : cur.announcementEn,
      announcementAr: b.announcementAr !== undefined ? cleanStr(b.announcementAr, 300) : cur.announcementAr,
      announcementActive: b.announcementActive !== undefined ? Boolean(b.announcementActive) : cur.announcementActive,
      heroHeadlineEn: b.heroHeadlineEn !== undefined ? cleanStr(b.heroHeadlineEn, 200) : cur.heroHeadlineEn,
      heroHeadlineAr: b.heroHeadlineAr !== undefined ? cleanStr(b.heroHeadlineAr, 200) : cur.heroHeadlineAr,
      heroSubtextEn: b.heroSubtextEn !== undefined ? cleanStr(b.heroSubtextEn, 500) : cur.heroSubtextEn,
      heroSubtextAr: b.heroSubtextAr !== undefined ? cleanStr(b.heroSubtextAr, 500) : cur.heroSubtextAr,
      heroImage: isSafeImageSrc(cleanStr(b.heroImage, 500)) ? cleanStr(b.heroImage, 500) : cur.heroImage,
      personalizeHeadlineEn: b.personalizeHeadlineEn !== undefined ? cleanStr(b.personalizeHeadlineEn, 200) : cur.personalizeHeadlineEn,
      personalizeHeadlineAr: b.personalizeHeadlineAr !== undefined ? cleanStr(b.personalizeHeadlineAr, 200) : cur.personalizeHeadlineAr,
      personalizeTextEn: b.personalizeTextEn !== undefined ? cleanStr(b.personalizeTextEn, 600) : cur.personalizeTextEn,
      personalizeTextAr: b.personalizeTextAr !== undefined ? cleanStr(b.personalizeTextAr, 600) : cur.personalizeTextAr,
      storyHeadlineEn: b.storyHeadlineEn !== undefined ? cleanStr(b.storyHeadlineEn, 200) : cur.storyHeadlineEn,
      storyHeadlineAr: b.storyHeadlineAr !== undefined ? cleanStr(b.storyHeadlineAr, 200) : cur.storyHeadlineAr,
      storyTextEn: b.storyTextEn !== undefined ? cleanStr(b.storyTextEn, 1200) : cur.storyTextEn,
      storyTextAr: b.storyTextAr !== undefined ? cleanStr(b.storyTextAr, 1200) : cur.storyTextAr,
      storyImage: isSafeImageSrc(cleanStr(b.storyImage, 500)) ? cleanStr(b.storyImage, 500) : cur.storyImage,
      contactEmail: b.contactEmail !== undefined ? cleanStr(b.contactEmail, 160) : cur.contactEmail,
      contactPhone: b.contactPhone !== undefined ? cleanStr(b.contactPhone, 60) : cur.contactPhone,
      contactAddressEn: b.contactAddressEn !== undefined ? cleanStr(b.contactAddressEn, 240) : cur.contactAddressEn,
      contactAddressAr: b.contactAddressAr !== undefined ? cleanStr(b.contactAddressAr, 240) : cur.contactAddressAr,
      instagramUrl: b.instagramUrl !== undefined ? cleanStr(b.instagramUrl, 300) : cur.instagramUrl,
      facebookUrl: b.facebookUrl !== undefined ? cleanStr(b.facebookUrl, 300) : cur.facebookUrl,
      tiktokUrl: b.tiktokUrl !== undefined ? cleanStr(b.tiktokUrl, 300) : cur.tiktokUrl,
      shippingFeeDefault: b.shippingFeeDefault !== undefined ? cleanPositiveNum(b.shippingFeeDefault, cur.shippingFeeDefault) : cur.shippingFeeDefault,
      freeShippingThreshold: b.freeShippingThreshold !== undefined ? cleanPositiveNum(b.freeShippingThreshold, cur.freeShippingThreshold) : cur.freeShippingThreshold,
    };
    db.websiteSettings = updated;
    saveDb(db);
    res.json({ settings: updated });
  });

  app.put('/api/admin/messages/:id', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const msg = db.contactMessages.find((m) => m.id === req.params.id);
    if (!msg) {
      res.status(404).json({ error: 'Message not found' });
      return;
    }
    msg.status = req.body?.status === 'read' ? 'read' : 'new';
    saveDb(db);
    res.json({ message: msg });
  });

  // Serve pure HTML5/CSS3/Vanilla JS multi-page version at /zekra-zone
  const vanillaSiteDir = path.resolve(process.cwd(), 'zekra-zone');
  if (fs.existsSync(vanillaSiteDir)) {
    app.use('/zekra-zone', express.static(vanillaSiteDir, { index: 'index.html', maxAge: '1h' }));
  }

  // ── Vite Dev Middleware or Production Static Serving ────────────────────
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`Zekra Zone server listening on port ${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
