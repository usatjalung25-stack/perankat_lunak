import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type {
  PublicUser,
  SchoolDatabase,
  UserAccount,
} from '../src/shared/types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.resolve(DATA_DIR, 'school_portal.json');
export const UPLOADS_DIR = path.resolve(DATA_DIR, 'uploads');

// Precomputed salted scrypt hash for initial Admin (ADmin28) so no plaintext credential exists in source code.
export const INITIAL_ADMIN_USERNAME = 'ADmin28';
export const INITIAL_ADMIN_PASSWORD_HASH =
  '6dd4c0ab1c4ed2039c80412f9c37845b:74e078801bb566d585f79e84635c2f85aa898cff03e7ad9bd8fc894d8ae7391d9f51a217ad0ddc36c6efa27e5d3e17ae06d5fb15f365d61d4d87fd9a9780473c';

const BLOCKED_UPLOAD_EXTENSIONS = new Set([
  '.html',
  '.htm',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.jsx',
  '.tsx',
  '.php',
  '.sh',
  '.bash',
  '.bat',
  '.cmd',
  '.exe',
  '.dll',
  '.msi',
  '.ps1',
  '.vbs',
]);

function ensureDirs(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  }
}

function createInitialSeed(): SchoolDatabase {
  const now = new Date();

  const users: UserAccount[] = [
    {
      id: 'u-admin',
      username: INITIAL_ADMIN_USERNAME,
      nisnOrNip: INITIAL_ADMIN_USERNAME,
      name: 'Administrator Sekolah',
      role: 'admin',
      subRole: 'Administrator Utama Portal Akademik',
      passwordHash: INITIAL_ADMIN_PASSWORD_HASH,
      active: true,
      createdAt: now.toISOString(),
    },
  ];

  return {
    settings: {
      schoolName: 'SMK Teknologi Informatika UTDI',
      academicTerm: 'Semester Gasal 2026/2027',
      portalTitle: 'SIAKAD E-Learning',
      heroHeadline: 'Portal Presensi, Perizinan & Pembelajaran Digital',
      primaryColor: '#1D4ED8',
      sidebarColor: '#0F2A4A',
      logoUrl: '',
      latitude: -7.7872,
      longitude: 110.4085,
      radiusMeters: 150,
      strictGeofence: true,
      updatedAt: now.toISOString(),
      updatedBy: 'Sistem Portal',
    },
    users,
    classes: [],
    teachers: [],
    parents: [],
    students: [],
    schedules: [],
    attendances: [],
    leaves: [],
    counselings: [],
    notifications: [],
    announcements: [],
    tasks: [],
    submissions: [],
  };
}

let cachedDb: SchoolDatabase | null = null;

export function getDb(): SchoolDatabase {
  if (cachedDb) return cachedDb;
  ensureDirs();
  if (!fs.existsSync(DB_FILE)) {
    const seed = createInitialSeed();
    fs.writeFileSync(DB_FILE, JSON.stringify(seed, null, 2), 'utf8');
    cachedDb = seed;
    return cachedDb;
  }
  const raw = fs.readFileSync(DB_FILE, 'utf8');
  const parsed = JSON.parse(raw) as Partial<SchoolDatabase>;
  parsed.settings = {
    portalTitle: 'SIAKAD E-Learning',
    heroHeadline: 'Portal Presensi, Perizinan & Pembelajaran Digital',
    primaryColor: '#1D4ED8',
    sidebarColor: '#0F2A4A',
    logoUrl: '',
    ...(parsed.settings ?? {}),
  } as SchoolDatabase['settings'];
  parsed.announcements = Array.isArray(parsed.announcements) ? parsed.announcements : [];

  // Ensure legacy unclaimed admin is upgraded to ADmin28 if upgrading an older database file
  if (Array.isArray(parsed.users)) {
    const legacyAdmin = parsed.users.find(
      (u) => u.id === 'u-admin' && u.role === 'admin' && u.username === 'admin' && !u.passwordHash,
    );
    if (legacyAdmin) {
      legacyAdmin.username = INITIAL_ADMIN_USERNAME;
      legacyAdmin.nisnOrNip = INITIAL_ADMIN_USERNAME;
      legacyAdmin.passwordHash = INITIAL_ADMIN_PASSWORD_HASH;
      fs.writeFileSync(DB_FILE, JSON.stringify(parsed, null, 2), 'utf8');
    }
  }

  cachedDb = parsed as SchoolDatabase;
  return cachedDb;
}

export function saveDb(db: SchoolDatabase): void {
  ensureDirs();
  cachedDb = db;
  const tmpFile = `${DB_FILE}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpFile, DB_FILE);
}

export function toPublicUser(db: SchoolDatabase, user: UserAccount): PublicUser {
  const base: PublicUser = {
    id: user.id,
    username: user.username,
    nisnOrNip: user.nisnOrNip,
    name: user.name,
    role: user.role,
    subRole: user.subRole,
  };
  if (user.role === 'siswa') {
    const stu = db.students.find((s) => s.userId === user.id);
    const cls = stu ? db.classes.find((c) => c.id === stu.classId) : undefined;
    base.classId = stu?.classId;
    base.className = cls?.name;
  }
  if (user.role === 'orang_tua') {
    const parent = db.parents.find((p) => p.userId === user.id);
    base.childNisList = parent?.childNisList ?? [];
  }
  return base;
}

export function saveSafeUploadFile(originalName: string, base64Content: string): {
  storedFileName: string;
  safeDisplayName: string;
} {
  ensureDirs();
  const safeBase = path.basename(originalName).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80) || 'lampiran.bin';
  const ext = path.extname(safeBase).toLowerCase();
  if (BLOCKED_UPLOAD_EXTENSIONS.has(ext)) {
    throw new Error(`Jenis berkas ${ext} tidak diizinkan demi keamanan.`);
  }

  const storedFileName = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}-${safeBase}`;
  const resolved = path.resolve(UPLOADS_DIR, storedFileName);
  if (!resolved.startsWith(UPLOADS_DIR + path.sep)) {
    throw new Error('Nama file tidak valid.');
  }

  const cleanedBase64 = base64Content.includes(',') ? base64Content.split(',')[1] ?? '' : base64Content;
  const buf = Buffer.from(cleanedBase64, 'base64');
  if (buf.length === 0) {
    throw new Error('Berkas kosong atau tidak valid.');
  }
  if (buf.length > 2 * 1024 * 1024) {
    throw new Error('Ukuran file maksimal 2 MB.');
  }

  // Block embedded active scripts inside SVG uploads to prevent XSS
  if (ext === '.svg') {
    const svgText = buf.toString('utf8');
    if (/<script[\s>]|on[a-z]+\s*=|javascript:/i.test(svgText)) {
      throw new Error('File SVG tidak boleh mengandung skrip atau event handler.');
    }
  }

  fs.writeFileSync(resolved, buf);
  return { storedFileName, safeDisplayName: safeBase };
}

export function resolveSafeUploadPath(storedFileName: string): string | null {
  const safeName = path.basename(storedFileName);
  const resolved = path.resolve(UPLOADS_DIR, safeName);
  if (!resolved.startsWith(UPLOADS_DIR + path.sep)) {
    return null;
  }
  if (!fs.existsSync(resolved)) {
    return null;
  }
  return resolved;
}
