import crypto from 'node:crypto';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { gradeExamSubmission } from './src/lib/grading/engine.ts';
import type {
  ExamSchedule,
  ExamSession,
  Question,
  Student,
  StudentAnswerValue,
  ViolationLog,
} from './src/types/cbt.ts';
import { store } from './server/store.ts';
import {
  clearRuntimeSupabaseConfig,
  deleteQuestionFromSupabase,
  deleteStudentFromSupabase,
  getPublicSupabaseConfig,
  saveRuntimeSupabaseConfig,
  scheduleSupabaseMirror,
  syncAllToSupabase,
  testSupabaseConnection,
} from './server/supabaseBridge.ts';

const PORT = 3000;
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

interface AuthPayload {
  role: 'proctor' | 'student';
  sessionId?: string;
  studentId?: string;
  examId?: string;
  exp: number;
}

interface AuthedRequest extends Request {
  auth?: AuthPayload;
}

function signToken(payload: AuthPayload): string {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token: string): AuthPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf-8')) as AuthPayload;
    if (!parsed || typeof parsed.exp !== 'number' || Date.now() > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function hashPin(pin: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(pin, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPinHash(pin: string, stored: string): boolean {
  const [salt, keyHex] = stored.split(':');
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = crypto.scryptSync(pin, salt, 64);
  return keyBuf.length === derived.length && crypto.timingSafeEqual(keyBuf, derived);
}

function constantTimeCompare(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function extractBearer(req: Request): AuthPayload | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return verifyToken(token);
}

function requireProctor(req: AuthedRequest, res: Response, next: NextFunction) {
  const auth = extractBearer(req);
  if (!auth || auth.role !== 'proctor') {
    res.status(401).json({ error: 'Sesi proktor tidak valid atau telah berakhir.' });
    return;
  }
  req.auth = auth;
  next();
}

function requireStudent(req: AuthedRequest, res: Response, next: NextFunction) {
  const auth = extractBearer(req);
  if (!auth || auth.role !== 'student' || !auth.sessionId) {
    res.status(401).json({ error: 'Sesi peserta tidak valid.' });
    return;
  }
  req.auth = auth;
  next();
}

function generateRandomToken(prefix = 'CBT'): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let suffix = '';
  for (let i = 0; i < 6; i++) {
    suffix += chars[crypto.randomInt(0, chars.length)];
  }
  return `${prefix}${suffix}`;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '10mb' }));

  // Public school info for login portal
  app.get('/api/public/school', (_req, res) => {
    const activeExam = store.state.exams.find((e) => e.status === 'active') ?? null;
    res.json({
      school: store.state.school,
      activeExamSummary: activeExam
        ? {
            id: activeExam.id,
            title: activeExam.title,
            subject: activeExam.subject,
            durationMinutes: activeExam.durationMinutes,
            status: activeExam.status,
          }
        : null,
    });
  });

  // Proctor auth status
  app.get('/api/auth/proctor-status', (_req, res) => {
    const envPin = process.env.PROCTOR_PIN?.trim() ?? '';
    const usesEnvPin = envPin.length > 0;
    const needsSetup = !usesEnvPin && !store.state.proctorPinHash;
    res.json({ needsSetup, usesEnvPin });
  });

  // First-run Proctor PIN setup (locks itself once claimed)
  app.post('/api/auth/setup-proctor', (req, res) => {
    const envPin = process.env.PROCTOR_PIN?.trim() ?? '';
    if (envPin.length > 0 || store.state.proctorPinHash) {
      res.status(403).json({ error: 'PIN Proktor sudah dikonfigurasi sebelumnya.' });
      return;
    }
    const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
    if (pin.length < 4 || pin.length > 32) {
      res.status(400).json({ error: 'PIN Proktor harus terdiri dari 4 hingga 32 karakter.' });
      return;
    }
    store.state.proctorPinHash = hashPin(pin);
    store.scheduleSave();
    const token = signToken({
      role: 'proctor',
      exp: Date.now() + 12 * 60 * 60 * 1000,
    });
    res.json({ token });
  });

  // Proctor login
  app.post('/api/auth/login-proctor', (req, res) => {
    const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
    if (!pin) {
      res.status(400).json({ error: 'Masukkan PIN Proktor.' });
      return;
    }
    const envPin = process.env.PROCTOR_PIN?.trim() ?? '';
    let valid = false;
    if (envPin.length > 0) {
      valid = constantTimeCompare(pin, envPin);
    } else if (store.state.proctorPinHash) {
      valid = verifyPinHash(pin, store.state.proctorPinHash);
    } else {
      res.status(400).json({ error: 'PIN Proktor belum diaktivasi.' });
      return;
    }
    if (!valid) {
      res.status(401).json({ error: 'PIN Proktor salah. Silakan periksa kembali.' });
      return;
    }
    const token = signToken({
      role: 'proctor',
      exp: Date.now() + 12 * 60 * 60 * 1000,
    });
    res.json({ token });
  });

  // Student login & exam initialization
  app.post('/api/student/login', (req, res) => {
    const nis = typeof req.body?.nis === 'string' ? req.body.nis.trim() : '';
    const examToken = typeof req.body?.token === 'string' ? req.body.token.trim().toUpperCase() : '';

    if (!nis || !examToken) {
      res.status(400).json({ error: 'Nomor Induk Siswa (NIS) dan Token Ujian wajib diisi.' });
      return;
    }

    const student = store.state.students.find((s) => s.nis === nis);
    if (!student) {
      res.status(404).json({ error: `Peserta dengan NIS "${nis}" tidak ditemukan dalam daftar peserta.` });
      return;
    }

    const exam = store.state.exams.find(
      (e) => e.status === 'active' && e.token.toUpperCase() === examToken
    );
    if (!exam) {
      res.status(401).json({
        error: 'Token Ujian tidak cocok dengan jadwal asesmen yang sedang aktif.',
      });
      return;
    }

    let session = store.state.sessions.find(
      (s) => s.examId === exam.id && s.studentId === student.id
    );

    if (!session) {
      session = {
        id: `sess-${crypto.randomUUID().slice(0, 8)}`,
        examId: exam.id,
        studentId: student.id,
        studentNis: student.nis,
        studentName: student.name,
        className: student.className,
        status: 'in_progress',
        startedAt: new Date().toISOString(),
        submittedAt: null,
        lastSyncedAt: new Date().toISOString(),
        answers: {},
        doubtfulQuestionIds: [],
        violationCount: 0,
        violationLogs: [],
        score: null,
        maxScore: null,
        percentage: null,
        passed: null,
        correctCount: 0,
        wrongCount: 0,
        unansweredCount: 0,
        gradingBreakdown: [],
      };
      store.state.sessions.push(session);
      store.scheduleSave();
      scheduleSupabaseMirror();
    }

    const examQuestions = store.state.questions
      .filter((q) => q.examId === exam.id)
      .sort((a, b) => a.orderIndex - b.orderIndex);

    const authToken = signToken({
      role: 'student',
      sessionId: session.id,
      studentId: student.id,
      examId: exam.id,
      exp: Date.now() + 8 * 60 * 60 * 1000,
    });

    res.json({
      authToken,
      school: store.state.school,
      student,
      exam,
      session,
      questions: examQuestions.map((q) => store.sanitizeQuestion(q)),
    });
  });

  // High-concurrency idempotent Auto Sync endpoint
  app.post('/api/student/sync', requireStudent, (req: AuthedRequest, res) => {
    const session = store.state.sessions.find((s) => s.id === req.auth?.sessionId);
    if (!session) {
      res.status(404).json({ error: 'Sesi ujian tidak ditemukan.' });
      return;
    }
    const exam = store.state.exams.find((e) => e.id === session.examId);
    if (!exam) {
      res.status(404).json({ error: 'Jadwal ujian tidak ditemukan.' });
      return;
    }

    if (session.status === 'submitted') {
      res.json({ session, serverStatus: 'submitted' });
      return;
    }

    // If proctor unlocked the session on server, let client know
    const incomingAnswers = req.body?.answers as Record<string, StudentAnswerValue> | undefined;
    const incomingDoubtful = req.body?.doubtfulQuestionIds as string[] | undefined;
    const incomingViolations = req.body?.violationLogs as ViolationLog[] | undefined;
    const clientViolationCount = Number(req.body?.violationCount ?? 0);

    if (incomingAnswers && typeof incomingAnswers === 'object') {
      session.answers = { ...session.answers, ...incomingAnswers };
    }
    if (Array.isArray(incomingDoubtful)) {
      session.doubtfulQuestionIds = incomingDoubtful.filter((id) => typeof id === 'string');
    }
    if (Array.isArray(incomingViolations)) {
      const existingIds = new Set(session.violationLogs.map((v) => v.id));
      for (const v of incomingViolations) {
        if (v && typeof v.id === 'string' && !existingIds.has(v.id)) {
          session.violationLogs.push(v);
          existingIds.add(v.id);
        }
      }
      if (Number.isFinite(clientViolationCount) && clientViolationCount > session.violationCount) {
        session.violationCount = Math.max(session.violationCount, session.violationLogs.length, clientViolationCount);
      }
    }

    if (session.violationCount >= exam.maxViolations && session.status === 'in_progress') {
      session.status = 'locked';
    }

    session.lastSyncedAt = new Date().toISOString();
    store.scheduleSave();
    scheduleSupabaseMirror();

    res.json({
      session,
      serverStatus: session.status,
    });
  });

  // Final sync & server-side Automatic Grading
  app.post('/api/student/submit', requireStudent, (req: AuthedRequest, res) => {
    const session = store.state.sessions.find((s) => s.id === req.auth?.sessionId);
    if (!session) {
      res.status(404).json({ error: 'Sesi ujian tidak ditemukan.' });
      return;
    }
    const exam = store.state.exams.find((e) => e.id === session.examId);
    if (!exam) {
      res.status(404).json({ error: 'Jadwal ujian tidak ditemukan.' });
      return;
    }
    if (session.status === 'locked') {
      res.status(403).json({
        error: 'Sesi ujian terkunci karena pelanggaran. Hubungi Proktor untuk membuka kunci.',
      });
      return;
    }

    if (session.status !== 'submitted') {
      const incomingAnswers = req.body?.answers as Record<string, StudentAnswerValue> | undefined;
      const incomingDoubtful = req.body?.doubtfulQuestionIds as string[] | undefined;
      if (incomingAnswers && typeof incomingAnswers === 'object') {
        session.answers = { ...session.answers, ...incomingAnswers };
      }
      if (Array.isArray(incomingDoubtful)) {
        session.doubtfulQuestionIds = incomingDoubtful.filter((id) => typeof id === 'string');
      }

      const examQuestions = store.state.questions.filter((q) => q.examId === exam.id);
      const graded = gradeExamSubmission(examQuestions, session.answers, store.state.school.kkm);

      session.status = 'submitted';
      session.submittedAt = new Date().toISOString();
      session.lastSyncedAt = session.submittedAt;
      session.score = graded.score;
      session.maxScore = graded.maxScore;
      session.percentage = graded.percentage;
      session.passed = graded.passed;
      session.correctCount = graded.correctCount;
      session.wrongCount = graded.wrongCount;
      session.unansweredCount = graded.unansweredCount;
      session.gradingBreakdown = graded.gradingBreakdown;
      store.scheduleSave();
      scheduleSupabaseMirror();
    }

    res.json({
      session: {
        ...session,
        gradingBreakdown: exam.showReviewToStudent ? session.gradingBreakdown : [],
      },
      exam,
      school: store.state.school,
    });
  });

  // Proctor / Admin APIs
  app.get('/api/admin/bootstrap', requireProctor, (_req, res) => {
    res.json({
      school: store.state.school,
      students: store.state.students,
      exams: store.state.exams,
      questions: store.state.questions,
      sessions: store.state.sessions,
    });
  });

  app.put('/api/admin/school', requireProctor, (req, res) => {
    const body = req.body ?? {};
    const kkm = Number(body.kkm);
    let nextLogoUrl = store.state.school.logoUrl ?? '';
    if (typeof body.logoUrl === 'string') {
      const trimmedLogo = body.logoUrl.trim();
      if (trimmedLogo === '') {
        nextLogoUrl = '';
      } else if (
        /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(trimmedLogo) &&
        trimmedLogo.length <= 3_000_000
      ) {
        nextLogoUrl = trimmedLogo;
      } else if (/^https?:\/\//i.test(trimmedLogo) || trimmedLogo.startsWith('/')) {
        nextLogoUrl = trimmedLogo;
      }
    }
    store.state.school = {
      name: typeof body.name === 'string' && body.name.trim() ? body.name.trim() : store.state.school.name,
      institutionType: body.institutionType === 'Sekolah' ? 'Sekolah' : 'Madrasah',
      npsn: typeof body.npsn === 'string' ? body.npsn.trim() : store.state.school.npsn,
      academicYear:
        typeof body.academicYear === 'string' && body.academicYear.trim()
          ? body.academicYear.trim()
          : store.state.school.academicYear,
      semester: body.semester === 'Genap' ? 'Genap' : 'Ganjil',
      kkm: Number.isFinite(kkm) && kkm >= 0 && kkm <= 100 ? kkm : store.state.school.kkm,
      headmasterName:
        typeof body.headmasterName === 'string'
          ? body.headmasterName.trim()
          : store.state.school.headmasterName,
      address: typeof body.address === 'string' ? body.address.trim() : store.state.school.address,
      logoUrl: nextLogoUrl,
    };
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ school: store.state.school });
  });

  app.post('/api/admin/students', requireProctor, (req, res) => {
    const b = req.body ?? {};
    const nis = typeof b.nis === 'string' ? b.nis.trim() : '';
    const name = typeof b.name === 'string' ? b.name.trim() : '';
    if (!nis || !name) {
      res.status(400).json({ error: 'NIS dan Nama Peserta wajib diisi.' });
      return;
    }
    if (store.state.students.some((s) => s.nis === nis)) {
      res.status(409).json({ error: `NIS ${nis} sudah terdaftar.` });
      return;
    }
    const student: Student = {
      id: `stu-${crypto.randomUUID().slice(0, 8)}`,
      nis,
      name,
      className: typeof b.className === 'string' && b.className.trim() ? b.className.trim() : 'XII',
      room: typeof b.room === 'string' && b.room.trim() ? b.room.trim() : 'Ruang 01',
      seatNumber: typeof b.seatNumber === 'string' && b.seatNumber.trim() ? b.seatNumber.trim() : '01',
      accessCode:
        typeof b.accessCode === 'string' && b.accessCode.trim()
          ? b.accessCode.trim()
          : `${name.slice(0, 3).toUpperCase()}-${crypto.randomInt(1000, 9999)}`,
    };
    store.state.students.push(student);
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ student });
  });

  app.post('/api/admin/students/bulk', requireProctor, (req, res) => {
    const items = Array.isArray(req.body?.students) ? req.body.students : [];
    const added: Student[] = [];
    const existingNis = new Set(store.state.students.map((s) => s.nis));
    for (const item of items) {
      const nis = typeof item?.nis === 'string' ? item.nis.trim() : String(item?.nis ?? '').trim();
      const name = typeof item?.name === 'string' ? item.name.trim() : '';
      if (!nis || !name || existingNis.has(nis)) continue;
      existingNis.add(nis);
      const stu: Student = {
        id: `stu-${crypto.randomUUID().slice(0, 8)}`,
        nis,
        name,
        className: typeof item?.className === 'string' && item.className.trim() ? item.className.trim() : 'XII',
        room: typeof item?.room === 'string' && item.room.trim() ? item.room.trim() : 'Ruang 01',
        seatNumber: typeof item?.seatNumber === 'string' && item.seatNumber.trim() ? item.seatNumber.trim() : '01',
        accessCode: `${name.slice(0, 3).toUpperCase()}-${crypto.randomInt(1000, 9999)}`,
      };
      store.state.students.push(stu);
      added.push(stu);
    }
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ addedCount: added.length, students: store.state.students });
  });

  app.delete('/api/admin/students/:id', requireProctor, async (req, res) => {
    const { id } = req.params;
    const targetStudent = store.state.students.find((s) => s.id === id);
    if (!targetStudent) {
      res.status(404).json({ error: 'Peserta tidak ditemukan.' });
      return;
    }
    let supabaseDeleted = false;
    try {
      const supaRes = await deleteStudentFromSupabase(targetStudent);
      supabaseDeleted = supaRes.deleted;
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Gagal menghapus peserta dari Supabase.',
      });
      return;
    }
    store.state.students = store.state.students.filter((s) => s.id !== id);
    store.scheduleSave();
    res.json({ ok: true, supabaseDeleted });
  });

  app.post('/api/admin/questions', requireProctor, (req, res) => {
    const q = req.body as Partial<Question>;
    if (!q || !q.prompt || !q.type || !q.examId) {
      res.status(400).json({ error: 'Data soal tidak lengkap.' });
      return;
    }
    const examQuestions = store.state.questions.filter((item) => item.examId === q.examId);
    const created: Question = {
      id: `q-${crypto.randomUUID().slice(0, 8)}`,
      examId: q.examId,
      orderIndex: q.orderIndex ?? examQuestions.length + 1,
      type: q.type,
      subject: q.subject?.trim() || 'Umum',
      stimulus: q.stimulus,
      stimulusImageUrl: q.stimulusImageUrl,
      prompt: q.prompt,
      points: Number.isFinite(Number(q.points)) && Number(q.points) > 0 ? Number(q.points) : 10,
      explanation: q.explanation,
      options: q.options,
      correctOptionId: q.correctOptionId,
      correctOptionIds: q.correctOptionIds,
      statements: q.statements,
      leftItems: q.leftItems,
      rightItems: q.rightItems,
      correctPairs: q.correctPairs,
      acceptedAnswers: q.acceptedAnswers,
      isNumeric: q.isNumeric,
    };
    store.state.questions.push(created);
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ question: created });
  });

  app.put('/api/admin/questions/:id', requireProctor, (req, res) => {
    const { id } = req.params;
    const idx = store.state.questions.findIndex((q) => q.id === id);
    if (idx === -1) {
      res.status(404).json({ error: 'Soal tidak ditemukan.' });
      return;
    }
    const existing = store.state.questions[idx];
    const updated: Question = {
      ...existing,
      ...req.body,
      id: existing.id,
    };
    store.state.questions[idx] = updated;
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ question: updated });
  });

  app.post('/api/admin/questions/bulk', requireProctor, (req, res) => {
    const items = Array.isArray(req.body?.questions) ? (req.body.questions as Partial<Question>[]) : [];
    const examId = typeof req.body?.examId === 'string' ? req.body.examId : store.state.exams[0]?.id;
    if (!examId || items.length === 0) {
      res.status(400).json({ error: 'Tidak ada soal valid untuk diimpor.' });
      return;
    }
    let nextOrder = store.state.questions.filter((q) => q.examId === examId).length + 1;
    const added: Question[] = [];
    for (const item of items) {
      if (!item.prompt || !item.type) continue;
      const created: Question = {
        id: `q-${crypto.randomUUID().slice(0, 8)}`,
        examId,
        orderIndex: nextOrder++,
        type: item.type,
        subject: item.subject?.trim() || 'Umum',
        stimulus: item.stimulus,
        stimulusImageUrl: item.stimulusImageUrl,
        prompt: item.prompt,
        points: Number.isFinite(Number(item.points)) && Number(item.points) > 0 ? Number(item.points) : 10,
        explanation: item.explanation,
        options: item.options,
        correctOptionId: item.correctOptionId,
        correctOptionIds: item.correctOptionIds,
        statements: item.statements,
        leftItems: item.leftItems,
        rightItems: item.rightItems,
        correctPairs: item.correctPairs,
        acceptedAnswers: item.acceptedAnswers,
        isNumeric: item.isNumeric,
      };
      store.state.questions.push(created);
      added.push(created);
    }
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ addedCount: added.length, questions: store.state.questions });
  });

  app.delete('/api/admin/questions/:id', requireProctor, async (req, res) => {
    const { id } = req.params;
    const targetQuestion = store.state.questions.find((q) => q.id === id);
    if (!targetQuestion) {
      res.status(404).json({ error: 'Soal tidak ditemukan.' });
      return;
    }
    let supabaseDeleted = false;
    try {
      const supaRes = await deleteQuestionFromSupabase(targetQuestion);
      supabaseDeleted = supaRes.deleted;
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Gagal menghapus soal dari Supabase.',
      });
      return;
    }
    store.state.questions = store.state.questions.filter((q) => q.id !== id);
    store.scheduleSave();
    res.json({ ok: true, supabaseDeleted });
  });

  app.post('/api/admin/exams', requireProctor, (req, res) => {
    const b = req.body ?? {};
    if (!b.title || !b.subject) {
      res.status(400).json({ error: 'Judul dan Mata Pelajaran wajib diisi.' });
      return;
    }
    const created: ExamSchedule = {
      id: `exam-${crypto.randomUUID().slice(0, 8)}`,
      title: String(b.title).trim(),
      subject: String(b.subject).trim(),
      token:
        typeof b.token === 'string' && b.token.trim()
          ? b.token.trim().toUpperCase()
          : generateRandomToken(),
      durationMinutes: Number(b.durationMinutes) > 0 ? Number(b.durationMinutes) : 60,
      startTime: b.startTime || new Date().toISOString(),
      endTime: b.endTime || new Date(Date.now() + 3 * 60 * 60 * 1000).toISOString(),
      status: b.status === 'active' || b.status === 'closed' ? b.status : 'draft',
      maxViolations: Number(b.maxViolations) > 0 ? Number(b.maxViolations) : 3,
      showResultToStudent: Boolean(b.showResultToStudent ?? true),
      showReviewToStudent: Boolean(b.showReviewToStudent ?? true),
      randomizeQuestions: Boolean(b.randomizeQuestions ?? false),
    };
    store.state.exams.push(created);
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ exam: created });
  });

  app.put('/api/admin/exams/:id', requireProctor, (req, res) => {
    const { id } = req.params;
    const idx = store.state.exams.findIndex((e) => e.id === id);
    if (idx === -1) {
      res.status(404).json({ error: 'Jadwal tidak ditemukan.' });
      return;
    }
    const existing = store.state.exams[idx];
    const updated: ExamSchedule = {
      ...existing,
      ...req.body,
      id: existing.id,
      token:
        typeof req.body?.token === 'string' && req.body.token.trim()
          ? req.body.token.trim().toUpperCase()
          : existing.token,
    };
    store.state.exams[idx] = updated;
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ exam: updated });
  });

  app.post('/api/admin/exams/:id/rotate-token', requireProctor, (req, res) => {
    const { id } = req.params;
    const exam = store.state.exams.find((e) => e.id === id);
    if (!exam) {
      res.status(404).json({ error: 'Jadwal tidak ditemukan.' });
      return;
    }
    exam.token = generateRandomToken('UJN');
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ exam });
  });

  // Reset Peserta Terkunci (Proctor unlock)
  app.post('/api/admin/sessions/:id/reset', requireProctor, (req, res) => {
    const { id } = req.params;
    const mode = req.body?.mode === 'full_restart' ? 'full_restart' : 'unlock';
    const session = store.state.sessions.find((s) => s.id === id);
    if (!session) {
      res.status(404).json({ error: 'Sesi peserta tidak ditemukan.' });
      return;
    }

    if (mode === 'full_restart') {
      session.status = 'in_progress';
      session.startedAt = new Date().toISOString();
      session.submittedAt = null;
      session.answers = {};
      session.doubtfulQuestionIds = [];
      session.violationCount = 0;
      session.violationLogs = [];
      session.score = null;
      session.maxScore = null;
      session.percentage = null;
      session.passed = null;
      session.correctCount = 0;
      session.wrongCount = 0;
      session.unansweredCount = 0;
      session.gradingBreakdown = [];
    } else {
      session.status = 'in_progress';
      session.violationCount = 0;
      session.violationLogs.push({
        id: `unlock-${Date.now()}`,
        type: 'fullscreen_exit',
        message: 'Akses dibuka kembali oleh Proktor (Reset Peserta Terkunci)',
        timestamp: new Date().toISOString(),
      });
    }
    session.lastSyncedAt = new Date().toISOString();
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ session });
  });

  app.post('/api/admin/sessions/:id/force-submit', requireProctor, (req, res) => {
    const { id } = req.params;
    const session = store.state.sessions.find((s) => s.id === id);
    if (!session) {
      res.status(404).json({ error: 'Sesi peserta tidak ditemukan.' });
      return;
    }
    const examQuestions = store.state.questions.filter((q) => q.examId === session.examId);
    const graded = gradeExamSubmission(examQuestions, session.answers, store.state.school.kkm);
    session.status = 'submitted';
    session.submittedAt = new Date().toISOString();
    session.lastSyncedAt = session.submittedAt;
    session.score = graded.score;
    session.maxScore = graded.maxScore;
    session.percentage = graded.percentage;
    session.passed = graded.passed;
    session.correctCount = graded.correctCount;
    session.wrongCount = graded.wrongCount;
    session.unansweredCount = graded.unansweredCount;
    session.gradingBreakdown = graded.gradingBreakdown;
    store.scheduleSave();
    scheduleSupabaseMirror();
    res.json({ session });
  });

  // Supabase API Connection & Integration Settings (Proctor / Admin Only)
  app.get('/api/admin/supabase/config', requireProctor, (_req, res) => {
    res.json({ config: getPublicSupabaseConfig() });
  });

  app.put('/api/admin/supabase/config', requireProctor, (req, res) => {
    const b = req.body ?? {};
    const saved = saveRuntimeSupabaseConfig({
      url: typeof b.url === 'string' ? b.url : '',
      anonKey: typeof b.anonKey === 'string' ? b.anonKey : '',
      serviceRoleKey: typeof b.serviceRoleKey === 'string' ? b.serviceRoleKey : undefined,
      autoSyncEnabled: Boolean(b.autoSyncEnabled),
    });
    if (!saved.ok) {
      res.status(400).json({ error: saved.error });
      return;
    }
    res.json({ config: saved.config });
  });

  app.delete('/api/admin/supabase/config', requireProctor, (_req, res) => {
    res.json({ config: clearRuntimeSupabaseConfig() });
  });

  app.post('/api/admin/supabase/test', requireProctor, async (req, res) => {
    const b = req.body ?? {};
    const result = await testSupabaseConnection({
      url: typeof b.url === 'string' ? b.url : undefined,
      anonKey: typeof b.anonKey === 'string' ? b.anonKey : undefined,
      serviceRoleKey: typeof b.serviceRoleKey === 'string' ? b.serviceRoleKey : undefined,
    });
    res.json({ result, config: getPublicSupabaseConfig() });
  });

  app.post('/api/admin/supabase/sync-all', requireProctor, async (_req, res) => {
    try {
      const report = await syncAllToSupabase();
      res.json({ report, config: getPublicSupabaseConfig() });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Gagal menyinkronkan data ke Supabase.',
      });
    }
  });

  // Google Sheets Connection Config (Non-secret spreadsheet metadata only; OAuth token stays in client memory)
  const DEFAULT_SHEETS_CONFIG = {
    spreadsheetId: '',
    spreadsheetTitle: '',
    spreadsheetUrl: '',
    tabs: {
      schoolTab: 'Profil_Lembaga',
      studentsTab: 'Peserta',
      questionsTab: 'Bank_Soal',
      examsTab: 'Jadwal_Ujian',
      recapTab: 'Rekap_Nilai',
    },
    lastSyncedAt: null as string | null,
  };

  app.get('/api/admin/google-sheets/config', requireProctor, (_req, res) => {
    res.json({
      config: store.state.googleSheets ?? DEFAULT_SHEETS_CONFIG,
    });
  });

  app.put('/api/admin/google-sheets/config', requireProctor, (req, res) => {
    const b = req.body ?? {};
    const spreadsheetId = typeof b.spreadsheetId === 'string' ? b.spreadsheetId.trim() : '';
    if (!spreadsheetId || !/^[a-zA-Z0-9_-]{10,120}$/.test(spreadsheetId)) {
      res.status(400).json({ error: 'Spreadsheet ID Google Sheet tidak valid.' });
      return;
    }
    const rawUrl = typeof b.spreadsheetUrl === 'string' ? b.spreadsheetUrl.trim() : '';
    const safeUrl =
      rawUrl && /^https:\/\/docs\.google\.com\/spreadsheets\//i.test(rawUrl)
        ? rawUrl
        : `https://docs.google.com/spreadsheets/d/${spreadsheetId}/edit`;

    const tabsInput = (b.tabs && typeof b.tabs === 'object' ? b.tabs : {}) as Record<string, unknown>;
    const cleanTab = (val: unknown, fallback: string) =>
      typeof val === 'string' && val.trim() ? val.trim().slice(0, 60) : fallback;

    store.state.googleSheets = {
      spreadsheetId,
      spreadsheetTitle:
        typeof b.spreadsheetTitle === 'string' && b.spreadsheetTitle.trim()
          ? b.spreadsheetTitle.trim().slice(0, 140)
          : `Spreadsheet (${spreadsheetId.slice(0, 8)}...)`,
      spreadsheetUrl: safeUrl,
      tabs: {
        schoolTab: cleanTab(tabsInput.schoolTab, 'Profil_Lembaga'),
        studentsTab: cleanTab(tabsInput.studentsTab, 'Peserta'),
        questionsTab: cleanTab(tabsInput.questionsTab, 'Bank_Soal'),
        examsTab: cleanTab(tabsInput.examsTab, 'Jadwal_Ujian'),
        recapTab: cleanTab(tabsInput.recapTab, 'Rekap_Nilai'),
      },
      lastSyncedAt:
        typeof b.lastSyncedAt === 'string' && b.lastSyncedAt.trim()
          ? b.lastSyncedAt.trim()
          : store.state.googleSheets?.lastSyncedAt ?? null,
    };
    store.scheduleSave();
    res.json({ config: store.state.googleSheets });
  });

  app.delete('/api/admin/google-sheets/config', requireProctor, (_req, res) => {
    store.state.googleSheets = null;
    store.scheduleSave();
    res.json({ config: DEFAULT_SHEETS_CONFIG });
  });

  // Vite middleware in development or static dist in production
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`DTShool server berjalan di http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Gagal menjalankan server:', err);
  process.exit(1);
});
