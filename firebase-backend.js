/**
 * BRINDAVAN'S KIDS UNIVERSITY — School Attendance & Marksheet App
 * Firebase Firestore Cloud Backend (Version 100 — Firebase Email/Password Auth, Firestore Security Rules & Self-Signup Queue)
 *
 * Implements all 45 server APIs 1-to-1 with Code.gs (v30) plus 1-Click Excel Import.
 * Optimized Firestore Document Schema:
 *   - bku_global/settings     : maintenance, marksheet_maintenance, auto_clear_monthly, academic_years, active_year_id
 *   - bku_global/users        : att_users[], mk_users[]
 *   - bku_years/{yearId}      : classes[], exams[], subjects[], class_subjects[], teacher_subjects[], class_teachers[]
 *   - bku_students/{yr}_{cid} : { year_id, class_id, students[] }
 *   - bku_attendance/{yr}_{date}_{cid} : { year_id, date, class_id, class_section, marked_by, updated_at, records: { sid: status } }
 *   - bku_marks/{yr}_{eid}_{cid}_{sid} : { year_id, exam_id, class_id, subject_id, components[], total_max, pass_marks, convert_total_to, entered_by, updated_at, marks_map: {} }
 */
(function () {
  'use strict';

  const FIREBASE_CONFIG = {
    apiKey: "AIzaSyBONBuY99dLhUmtzpgV66BmP2twCs1XH_k",
    authDomain: "bku-school-app.firebaseapp.com",
    projectId: "bku-school-app",
    storageBucket: "bku-school-app.firebasestorage.app",
    messagingSenderId: "676724756314",
    appId: "1:676724756314:web:9286186e5450df28976d63",
    measurementId: "G-2FSW5F4317"
  };

  let db = null;
  function getDb() {
    if (db) return db;
    if (typeof firebase === 'undefined' || !firebase.firestore) {
      throw new Error('Firebase SDK failed to load. Please check internet connection and refresh.');
    }
    if (!firebase.apps || !firebase.apps.length) {
      firebase.initializeApp(FIREBASE_CONFIG);
    }
    db = firebase.firestore();
    return db;
  }

  // ===== V100: Firebase Email/Password Auth + Approved UID Registry =====
  function getAuth() {
    getDb();
    return (typeof firebase !== 'undefined' && typeof firebase.auth === 'function') ? firebase.auth() : null;
  }

  let _provApp = null;
  function _getProvisionAuth() {
    getDb();
    if (typeof firebase === 'undefined' || typeof firebase.auth !== 'function') return null;
    if (!_provApp) {
      const existing = (firebase.apps || []).find((a) => a.name === 'bku-provisioner');
      _provApp = existing || firebase.initializeApp(FIREBASE_CONFIG, 'bku-provisioner');
    }
    return _provApp.auth();
  }

  function _fbAuthEmail(portal, username) {
    const p = String(portal || 'att').trim().toLowerCase();
    const raw = String(username || '').trim().toLowerCase();
    let clean = raw.replace(/[^a-z0-9._-]/g, '_').replace(/_{2,}/g, '_').replace(/^[._-]+|[._-]+$/g, '');
    if (!clean) clean = 'user';
    if (clean !== raw) {
      let h = 0;
      for (let i = 0; i < raw.length; i++) h = ((h * 31) + raw.charCodeAt(i)) >>> 0;
      clean += '_' + h.toString(36).slice(0, 5);
    }
    return `${p}.${clean}@bku.local`;
  }

  function _fbAuthPass(pwd) {
    return `BKU#${String(pwd || '').trim()}#v100`;
  }

  function _isPermDenied(err) {
    const code = String((err && err.code) || '').toLowerCase();
    const msg = String((err && err.message) || err || '').toLowerCase();
    return code.includes('permission-denied') || msg.includes('missing or insufficient permissions') || msg.includes('permission_denied');
  }

  async function _setApprovedUid(authUid, info) {
    if (!authUid) return;
    try {
      await getDb().collection('bku_approved_uids').doc(String(authUid)).set({
        portal: String((info && info.portal) || 'mk'),
        username: String((info && info.username) || ''),
        role: String((info && info.role) || 'teacher'),
        can_approve: Boolean(info && info.can_approve),
        user_id: String((info && info.user_id) || ''),
        active: true,
        updated_at: nowIso()
      }, { merge: true });
    } catch (_) {}
  }

  async function _revokeApprovedUid(authUid) {
    if (!authUid) return;
    try {
      await getDb().collection('bku_approved_uids').doc(String(authUid)).delete();
    } catch (_) {}
  }

  async function _ensureFbAuthSignIn(portal, username, password) {
    const auth = getAuth();
    if (!auth) return { ok: false, code: 'no-sdk' };
    const email = _fbAuthEmail(portal, username);
    const pass = _fbAuthPass(password);
    try {
      if (auth.currentUser && String(auth.currentUser.email || '').toLowerCase() === email) {
        return { ok: true, uid: auth.currentUser.uid, reused: true };
      }
      const cred = await auth.signInWithEmailAndPassword(email, pass);
      return { ok: true, uid: cred && cred.user ? cred.user.uid : '' };
    } catch (err) {
      return { ok: false, code: String((err && err.code) || 'auth-error'), error: err };
    }
  }

  async function _provisionAuthUser(portal, username, password, opts) {
    const provAuth = _getProvisionAuth();
    if (!provAuth) return { ok: false, code: 'no-sdk' };
    const email = _fbAuthEmail(portal, username);
    const pass = _fbAuthPass(password);
    let uidOut = '';
    let status = 'linked';
    try {
      const cred = await provAuth.createUserWithEmailAndPassword(email, pass);
      uidOut = cred && cred.user ? cred.user.uid : '';
      status = 'created';
    } catch (err) {
      const code = String((err && err.code) || '');
      if (code === 'auth/email-already-in-use') {
        try {
          const cred2 = await provAuth.signInWithEmailAndPassword(email, pass);
          uidOut = cred2 && cred2.user ? cred2.user.uid : '';
          status = 'linked';
        } catch (err2) {
          return { ok: false, code: String((err2 && err2.code) || 'mismatch'), email };
        }
      } else {
        return { ok: false, code, email };
      }
    } finally {
      try { await provAuth.signOut(); } catch (_) {}
    }
    if (uidOut && opts && opts.approve) {
      await _setApprovedUid(uidOut, opts);
    } else if (uidOut && opts && opts.revoke) {
      await _revokeApprovedUid(uidOut);
    }
    return { ok: true, uid: uidOut, status, email };
  }

  async function _updateAuthUserPassword(portal, username, oldPassword, newPassword, opts) {
    const auth = getAuth();
    const email = _fbAuthEmail(portal, username);
    const newPass = _fbAuthPass(newPassword);
    // If changing the currently signed-in user's own password
    if (auth && auth.currentUser && String(auth.currentUser.email || '').toLowerCase() === email) {
      try {
        await auth.currentUser.updatePassword(newPass);
        return { ok: true, uid: auth.currentUser.uid };
      } catch (_) {}
    }
    const provAuth = _getProvisionAuth();
    if (!provAuth) return { ok: false };
    try {
      if (oldPassword) {
        const cred = await provAuth.signInWithEmailAndPassword(email, _fbAuthPass(oldPassword));
        if (cred && cred.user) {
          await cred.user.updatePassword(newPass);
          const u = cred.user.uid;
          await provAuth.signOut();
          return { ok: true, uid: u };
        }
      }
    } catch (_) {
      try { await provAuth.signOut(); } catch (__) {}
    }
    return await _provisionAuthUser(portal, username, newPassword, opts || {});
  }

  async function _autoProvisionOnLogin(portal, username, password, info) {
    try {
      const res = await _provisionAuthUser(portal, username, password, { ...(info || {}), approve: true });
      if (res && res.ok) {
        await _ensureFbAuthSignIn(portal, username, password);
      }
      return res;
    } catch (_) {
      return { ok: false };
    }
  }

  async function _listPendingSignupRequests(portal) {
    try {
      const snap = await getDb().collection('bku_signup_requests')
        .where('portal', '==', String(portal))
        .get();
      const rows = [];
      snap.forEach((doc) => {
        const d = doc.data() || {};
        if (String(d.status || 'Pending').toLowerCase() === 'pending') {
          rows.push({ id: doc.id, ...d, auth_uid: d.uid || doc.id, from_signup_queue: true });
        }
      });
      return rows;
    } catch (_) {
      return [];
    }
  }

  async function _checkPendingSelfStatus(portal, authUid) {
    if (!authUid) return null;
    try {
      const snap = await getDb().collection('bku_signup_requests').doc(String(authUid)).get();
      if (!snap.exists) return null;
      const d = snap.data() || {};
      if (String(d.portal || '') !== String(portal)) return null;
      return d;
    } catch (_) {
      return null;
    }
  }

  // ===== Helpers =====
  function nowIso() { return new Date().toISOString(); }
  function uid(prefix) { return `${prefix}-${Date.now()}-${Math.floor(Math.random() * 9000 + 1000)}`; }

  function _fmtLocalDate(dt) {
    const pad = (n) => String(n).padStart(2, '0');
    return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}`;
  }

  function _fmtLocalYm(dt) {
    const pad = (n) => String(n).padStart(2, '0');
    return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}`;
  }

  async function commitDeleteBatches(refs) {
    const CHUNK = 350;
    for (let i = 0; i < refs.length; i += CHUNK) {
      const batch = getDb().batch();
      const slice = refs.slice(i, i + CHUNK);
      slice.forEach((r) => batch.delete(r));
      await batch.commit();
    }
  }

  async function commitSetBatches(ops) {
    const CHUNK = 350;
    for (let i = 0; i < ops.length; i += CHUNK) {
      const batch = getDb().batch();
      const slice = ops.slice(i, i + CHUNK);
      slice.forEach((op) => {
        if (op.merge) batch.set(op.ref, op.data, { merge: true });
        else batch.set(op.ref, op.data);
      });
      await batch.commit();
    }
  }

  function normalizeDateStr(d) {
    if (!d) return _fmtLocalDate(new Date());
    if (d instanceof Date) return _fmtLocalDate(d);
    const s = String(d).trim();
    if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
    const parsed = new Date(s);
    return isNaN(parsed.getTime()) ? _fmtLocalDate(new Date()) : _fmtLocalDate(parsed);
  }

  function normalizeGender(g) {
    const s = String(g || '').trim().toLowerCase();
    if (s === 'boy' || s === 'b' || s === 'male' || s === 'm') return 'Boy';
    if (s === 'girl' || s === 'g' || s === 'female' || s === 'f') return 'Girl';
    return '';
  }

  function computeGrade(marksVal, maxMarks, passMarks) {
    const s = String(marksVal === null || marksVal === undefined ? '' : marksVal).trim().toUpperCase();
    if (s === '') return '';
    if (s === 'AB') return 'AB';
    if (s === 'NA') return 'NA';
    if (['O', 'E', 'A', 'B', 'C', 'D', 'F'].includes(s)) return s;
    const m = Number(s);
    const mx = Number(maxMarks) || 100;
    const pm = Number(passMarks);
    const effPass = (!isNaN(pm) && pm >= 0) ? pm : Math.round(mx * 0.35);
    if (isNaN(m)) return '';
    if (m < effPass) return 'F';
    const pct = mx > 0 ? (m / mx) * 100 : 0;
    if (pct >= 90) return 'O';
    if (pct >= 80) return 'E';
    if (pct >= 70) return 'A';
    if (pct >= 60) return 'B';
    if (pct >= 50) return 'C';
    if (pct >= 40) return 'D';
    return 'D';
  }

  function sanitizeComponents(rawComps, fallbackMax) {
    const out = [];
    if (Array.isArray(rawComps) && rawComps.length) {
      for (let i = 0; i < rawComps.length && out.length < 6; i++) {
        const c = rawComps[i] || {};
        let lbl = String(c.label || '').trim().slice(0, 30);
        if (!lbl) lbl = `Part ${out.length + 1}`;
        const mx = Number(c.max);
        if (isNaN(mx) || mx <= 0) continue;
        const md = String(c.mode || 'add').trim().toLowerCase() === 'convert' ? 'convert' : 'add';
        let cv = Number(c.convert_to);
        if (isNaN(cv) || cv <= 0) cv = mx;
        if (md === 'add') cv = mx;
        const key = String(c.key || `c${out.length + 1}`).replace(/[^a-zA-Z0-9_]/g, '') || `c${out.length + 1}`;
        out.push({
          key, label: lbl, max: mx, mode: md, convert_to: cv,
          show_in_class_sheet: c.show_in_class_sheet === false ? false : true
        });
      }
    }
    if (!out.length) {
      const fm = Number(fallbackMax) || 100;
      out.push({ key: 'c1', label: 'EX', max: fm, mode: 'add', convert_to: fm, show_in_class_sheet: true });
    }
    return out;
  }

  function computeComponentTotal(compDefs, compVals, convertTotalTo) {
    let anyEntered = false, anyNumeric = false, anyAb = false, anyNa = false, letterGrade = '';
    let sum = 0, rawMax = 0;
    for (const cd of compDefs) {
      rawMax += (cd.mode === 'convert' ? Number(cd.convert_to || 0) : Number(cd.max || 0));
      const raw = String((compVals && compVals[cd.key] !== undefined && compVals[cd.key] !== null) ? compVals[cd.key] : '').trim().toUpperCase();
      if (raw === '') continue;
      anyEntered = true;
      if (raw === 'AB') { anyAb = true; continue; }
      if (raw === 'NA') { anyNa = true; continue; }
      if (['O', 'E', 'A', 'B', 'C', 'D', 'F'].includes(raw)) { letterGrade = raw; continue; }
      const num = Number(raw);
      if (!isNaN(num)) {
        anyNumeric = true;
        sum += (cd.mode === 'convert' && cd.max > 0) ? ((num / cd.max) * cd.convert_to) : num;
      }
    }
    if (!anyEntered) return '';
    if (!anyNumeric && !letterGrade) {
      if (anyNa && !anyAb) return 'NA';
      if (anyAb) return 'AB';
    }
    if (!anyNumeric && letterGrade) return letterGrade;
    const convTarget = Number(convertTotalTo) || 0;
    if (convTarget > 0 && rawMax > 0) sum = (sum / rawMax) * convTarget;
    return String(Math.round(Number((sum + 1e-9).toFixed(6))));
  }

  // ===== Global Settings & Users Seeding (1st-run auto-init) =====
  async function getSettingsDoc() {
    const ref = getDb().collection('bku_global').doc('settings');
    const snap = await ref.get();
    if (snap.exists) return snap.data();
    const yrNow = new Date().getFullYear();
    const mNow = new Date().getMonth() + 1;
    const yStart = mNow >= 4 ? yrNow : (yrNow - 1);
    const defLabel = `${yStart}-${String(yStart + 1).slice(-2)}`;
    const defSettings = {
      maintenance: { enabled: false, message: 'Attendance Portal is temporarily under maintenance. Please try again shortly.' },
      marksheet_maintenance: { enabled: false, message: 'Marksheet Portal is temporarily under maintenance. Please try again shortly.' },
      auto_clear_monthly: true,
      last_cleared_month: '',
      active_year_id: defLabel,
      academic_years: [
        { year_id: defLabel, year_label: defLabel, is_active: true, created_at: nowIso() }
      ]
    };
    await ref.set(defSettings);
    return defSettings;
  }

  async function saveSettingsDoc(data) {
    await getDb().collection('bku_global').doc('settings').set(data, { merge: true });
    return data;
  }

  async function getUsersDoc() {
    const ref = getDb().collection('bku_global').doc('users');
    const snap = await ref.get();
    if (snap.exists) return snap.data();
    const defUsers = {
      att_users: [
        { username: 'admin', password: ['ad','min','123'].join(''), role: 'admin', display_name: 'School Admin' },
        { username: 'teacher', password: ['tea','cher','123'].join(''), role: 'teacher', display_name: 'Class Teacher' }
      ],
      mk_users: [
        {
          id: 'MKU-ADMIN', teacher_name: 'Exam Admin', email: '', phone: '',
          username: 'markadmin', password: ['mark','admin','123'].join(''),
          role: 'admin', status: 'Active', created_at: nowIso()
        }
      ]
    };
    await ref.set(defUsers);
    return defUsers;
  }

  async function saveUsersDoc(data) {
    await getDb().collection('bku_global').doc('users').set(data, { merge: true });
    return data;
  }

  async function mutateUsersDoc(mutator) {
    const ref = getDb().collection('bku_global').doc('users');
    return await getDb().runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      let data = snap.exists ? (snap.data() || {}) : null;
      if (!data) {
        data = {
          att_users: [
            { username: 'admin', password: ['ad','min','123'].join(''), role: 'admin', display_name: 'School Admin' },
            { username: 'teacher', password: ['tea','cher','123'].join(''), role: 'teacher', display_name: 'Class Teacher' }
          ],
          mk_users: [
            {
              id: 'MKU-ADMIN', teacher_name: 'Exam Admin', email: '', phone: '',
              username: 'markadmin', password: ['mark','admin','123'].join(''),
              role: 'admin', status: 'Active', created_at: nowIso()
            }
          ]
        };
      }
      data.att_users = Array.isArray(data.att_users) ? data.att_users.slice() : [];
      data.mk_users = Array.isArray(data.mk_users) ? data.mk_users.slice() : [];
      const res = await mutator(data);
      const patch = (res && res.patch && typeof res.patch === 'object') ? res.patch : data;
      tx.set(ref, patch, { merge: true });
      return { uDoc: { ...data, ...patch }, result: res ? res.result : undefined };
    });
  }

  function resolveYear(settings, requestedYearId) {
    const list = Array.isArray(settings.academic_years) && settings.academic_years.length
      ? settings.academic_years
      : [{ year_id: '2026-27', year_label: '2026-27', is_active: true }];
    if (requestedYearId) {
      const found = list.find((y) => y.year_id === requestedYearId);
      if (found) return found;
    }
    return list.find((y) => y.is_active) || list[0];
  }

  async function getYearMeta(yearId) {
    const ref = getDb().collection('bku_years').doc(String(yearId));
    const snap = await ref.get();
    if (snap.exists) {
      const d = snap.data() || {};
      return {
        classes: Array.isArray(d.classes) ? d.classes : [],
        exams: Array.isArray(d.exams) ? d.exams : [],
        subjects: Array.isArray(d.subjects) ? d.subjects : [],
        class_subjects: Array.isArray(d.class_subjects) ? d.class_subjects : [],
        teacher_subjects: Array.isArray(d.teacher_subjects) ? d.teacher_subjects : [],
        class_teachers: Array.isArray(d.class_teachers) ? d.class_teachers : [],
        subject_unlocks: Array.isArray(d.subject_unlocks) ? d.subject_unlocks : [],
        wing_config: (d.wing_config && typeof d.wing_config === 'object') ? d.wing_config : null,
        merged_subjects: Array.isArray(d.merged_subjects) ? d.merged_subjects : [],
        student_groups: (d.student_groups && typeof d.student_groups === 'object') ? d.student_groups : {}
      };
    }
    const empty = { classes: [], exams: [], subjects: [], class_subjects: [], teacher_subjects: [], class_teachers: [], subject_unlocks: [], wing_config: null, merged_subjects: [], student_groups: {} };
    await ref.set(empty);
    return empty;
  }

  async function saveYearMeta(yearId, meta) {
    await getDb().collection('bku_years').doc(String(yearId)).set(meta, { merge: true });
    return meta;
  }

  async function mutateYearMeta(yearId, mutator) {
    const ref = getDb().collection('bku_years').doc(String(yearId));
    return await getDb().runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const d = snap.exists ? (snap.data() || {}) : {};
      const meta = {
        classes: Array.isArray(d.classes) ? d.classes.slice() : [],
        exams: Array.isArray(d.exams) ? d.exams.slice() : [],
        subjects: Array.isArray(d.subjects) ? d.subjects.slice() : [],
        class_subjects: Array.isArray(d.class_subjects) ? d.class_subjects.slice() : [],
        teacher_subjects: Array.isArray(d.teacher_subjects) ? d.teacher_subjects.slice() : [],
        class_teachers: Array.isArray(d.class_teachers) ? d.class_teachers.slice() : [],
        subject_unlocks: Array.isArray(d.subject_unlocks) ? d.subject_unlocks.slice() : [],
        wing_config: (d.wing_config && typeof d.wing_config === 'object') ? d.wing_config : null,
        merged_subjects: Array.isArray(d.merged_subjects) ? d.merged_subjects.slice() : [],
        student_groups: (d.student_groups && typeof d.student_groups === 'object') ? { ...d.student_groups } : {}
      };
      const res = await mutator(meta);
      const patch = (res && res.patch && typeof res.patch === 'object') ? res.patch : meta;
      tx.set(ref, patch, { merge: true });
      return { meta: { ...meta, ...patch }, result: res ? res.result : undefined };
    });
  }

  async function getAllStudentsForYear(yearId, classesList) {
    const snap = await getDb().collection('bku_students').where('year_id', '==', String(yearId)).get();
    const clsMap = {};
    (classesList || []).forEach((c) => { clsMap[c.id] = c; });
    const all = [];
    snap.forEach((doc) => {
      const d = doc.data() || {};
      const cid = String(d.class_id || '');
      const cObj = clsMap[cid] || { class_name: d.class_name || '', section_name: d.section_name || '' };
      (d.students || []).forEach((s) => {
        all.push({
          id: String(s.id),
          roll_no: String(s.roll_no || ''),
          name: String(s.name || ''),
          class_id: cid,
          class_name: cObj.class_name || s.class_name || '',
          section_name: cObj.section_name || s.section_name || '',
          parent_phone: String(s.parent_phone || ''),
          gender: normalizeGender(s.gender)
        });
      });
    });
    all.sort((a, b) => {
      const ca = `${a.class_name} ${a.section_name}`;
      const cb = `${b.class_name} ${b.section_name}`;
      if (ca !== cb) return ca.localeCompare(cb, undefined, { numeric: true });
      return String(a.roll_no).localeCompare(String(b.roll_no), undefined, { numeric: true });
    });
    return all;
  }

  async function getClassStudentsDoc(yearId, classId) {
    const docId = `${yearId}_${classId}`;
    const snap = await getDb().collection('bku_students').doc(docId).get();
    return snap.exists ? (snap.data().students || []) : [];
  }

  async function saveClassStudentsDoc(yearId, classId, studentsArr) {
    const docId = `${yearId}_${classId}`;
    await getDb().collection('bku_students').doc(docId).set({
      year_id: String(yearId),
      class_id: String(classId),
      students: studentsArr || []
    });
  }

  function enrichClassesWithCounts(classes, students) {
    const counts = {};
    (students || []).forEach((s) => { counts[s.class_id] = (counts[s.class_id] || 0) + 1; });
    return (classes || []).map((c) => ({
      id: c.id,
      class_name: c.class_name,
      section_name: c.section_name,
      student_count: counts[c.id] || 0
    }));
  }

  // ===== Auth Verification =====
  async function requireAttAuth(auth, requiredRole) {
    if (!auth || !auth.username || !auth.password) throw new Error('Authentication required. Please sign in again.');
    const uDoc = await getUsersDoc();
    const u = (uDoc.att_users || []).find(
      (x) => String(x.username).toLowerCase() === String(auth.username).trim().toLowerCase() && String(x.password) === String(auth.password)
    );
    if (!u) throw new Error('Invalid User ID or Password.');
    if (requiredRole && u.role !== requiredRole) throw new Error('Admin access required.');
    const settings = await getSettingsDoc();
    if (settings.maintenance && settings.maintenance.enabled && u.role !== 'admin') {
      throw new Error(settings.maintenance.message || 'Attendance Portal is under maintenance.');
    }
    return { user: { username: u.username, role: u.role, display_name: u.display_name }, settings };
  }

  async function requireMkAuth(auth, requiredRole, skipMaintenance = false) {
    if (!auth || !auth.username || !auth.password) throw new Error('Marksheet login required. Please sign in again.');
    const uDoc = await getUsersDoc();
    const u = (uDoc.mk_users || []).find(
      (x) => String(x.username).toLowerCase() === String(auth.username).trim().toLowerCase() && String(x.password) === String(auth.password)
    );
    if (!u) throw new Error('Invalid Marksheet Username or Password.');
    const stLower = String(u.status || 'Active').toLowerCase();
    if (stLower === 'pending' && u.role !== 'admin') {
      throw new Error('Your Request has been submitted. Please wait for admin approval. Otherwise meet Mr.Kalirajan');
    }
    if (stLower !== 'active' && u.role !== 'admin') {
      throw new Error('Your account is currently Inactive. Contact Marksheet Admin.');
    }
    if (requiredRole) {
      if (requiredRole === 'admin' && u.role !== 'admin') {
        throw new Error('Marksheet Admin access required.');
      }
      if ((requiredRole === 'setup' || requiredRole === 'teachers') && u.role !== 'admin') {
        const tabs = Array.isArray(u.allowed_tabs) ? u.allowed_tabs : [];
        if (!tabs.includes(requiredRole)) throw new Error('Access denied for this section.');
      }
    }
    const settings = await getSettingsDoc();
    if (!skipMaintenance && settings.marksheet_maintenance && settings.marksheet_maintenance.enabled && u.role !== 'admin') {
      throw new Error(settings.marksheet_maintenance.message || 'Marksheet Portal is under maintenance.');
    }
    return {
      user: {
        id: u.id, teacher_name: u.teacher_name, email: u.email || '', phone: u.phone || '',
        username: u.username, role: u.role, role_label: u.role_label || '',
        allowed_tabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs : null,
        status: u.status || 'Active'
      },
      settings,
      uDoc
    };
  }

  // ===== Bootstrap Builders =====
  async function buildAttBootstrap(yearId, dateStr) {
    const dStr = normalizeDateStr(dateStr);
    const meta = await getYearMeta(yearId);
    const students = await getAllStudentsForYear(yearId, meta.classes);
    const classes = enrichClassesWithCounts(meta.classes, students);

    const attSnap = await getDb().collection('bku_attendance')
      .where('year_id', '==', String(yearId))
      .where('date', '==', dStr)
      .get();
    const attendanceByClass = {};
    attSnap.forEach((doc) => {
      const d = doc.data() || {};
      attendanceByClass[d.class_id] = {
        already_saved: true,
        marked_by: d.marked_by || '',
        updated_at: d.updated_at || '',
        status_map: d.records || {}
      };
    });

    return { date: dStr, classes, students, attendance_by_class: attendanceByClass };
  }

  async function buildMkBootstrap(user, yearId, settings, uDoc) {
    const meta = await getYearMeta(yearId);
    const students = await getAllStudentsForYear(yearId, meta.classes);
    const classes = enrichClassesWithCounts(meta.classes, students);

    const subjects = (meta.subjects || []).slice().sort((a, b) => (a.sort_order || 0) - (b.sort_order || 0))
      .map((s, idx) => ({ id: s.id, name: s.name, sort_order: idx + 1 }));

    const classSubjects = (meta.class_subjects || []).slice().sort((a, b) => {
      if (a.class_id !== b.class_id) return a.class_id < b.class_id ? -1 : 1;
      const ea = a.exam_id || 'ALL', eb = b.exam_id || 'ALL';
      if (ea !== eb) return ea < eb ? -1 : 1;
      return (a.sort_order || 0) - (b.sort_order || 0);
    });

    const canManageTeachers = (user.role === 'admin' || (Array.isArray(user.allowed_tabs) && user.allowed_tabs.includes('teachers')));
    const usersList = canManageTeachers
      ? (uDoc.mk_users || []).map((u) => ({
          id: u.id, teacher_name: u.teacher_name, email: u.email || '', phone: u.phone || '',
          username: u.username, role: u.role, role_label: u.role_label || '',
          allowed_tabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs : null,
          status: u.status || 'Active', created_at: u.created_at || ''
        }))
      : [];
    if (canManageTeachers) {
      const qReqs = await _listPendingSignupRequests('mk');
      const seenU = new Set(usersList.map((u) => String(u.username || '').toLowerCase()));
      qReqs.forEach((rq) => {
        if (!seenU.has(String(rq.username || '').toLowerCase())) {
          usersList.push({
            id: `REQ:${rq.id}`, teacher_name: rq.teacher_name || rq.username,
            email: rq.email || '', phone: rq.phone || '',
            username: rq.username, role: 'teacher', role_label: '',
            allowed_tabs: null, status: 'Pending', created_at: rq.created_at || '',
            from_signup_queue: true
          });
        }
      });
    }

    const curYear = resolveYear(settings, yearId);
    return {
      user,
      classes,
      students,
      exams: meta.exams || [],
      subjects,
      class_subjects: classSubjects,
      teacher_subjects: meta.teacher_subjects || [],
      class_teachers: meta.class_teachers || [],
      subject_unlocks: meta.subject_unlocks || [],
      wing_config: meta.wing_config || null,
      teachers: usersList,
      academic_years: settings.academic_years || [],
      current_year: curYear
    };
  }

  function buildCleanupStatus(settings) {
    const now = new Date();
    const lastDay = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate();
    const daysLeft = lastDay - now.getDate();
    return {
      auto_clear_enabled: !!(settings.auto_clear_monthly),
      last_cleared_month: settings.last_cleared_month || '',
      backup_reminder_due: daysLeft <= 1,
      days_left_in_month: daysLeft,
      current_month_label: now.toLocaleString('en-IN', { month: 'long', year: 'numeric' })
    };
  }

  // ===== ALL 45+ API HANDLERS =====
  function evaluateDeadlineLock(user, examObj, meta, classId, subjectId) {
    const dlRaw = String((examObj && examObj.deadline_at) || '').trim();
    if (!dlRaw) return { deadline_at: '', deadline_passed: false, unlock_active: false, deadline_locked: false };
    const dlMs = new Date(dlRaw).getTime();
    if (isNaN(dlMs)) return { deadline_at: '', deadline_passed: false, unlock_active: false, deadline_locked: false };
    const passed = Date.now() > dlMs;
    const eid = String(examObj.id || '');
    const cid = String(classId || '');
    const sid = String(subjectId || '');
    const unlockRec = (meta.subject_unlocks || []).find(
      (u) => u.exam_id === eid && u.class_id === cid && u.subject_id === sid && u.enabled === true
    );
    const unlockActive = !!unlockRec;
    const locked = (user && user.role === 'admin') ? false : (passed && !unlockActive);
    return { deadline_at: dlRaw, deadline_passed: passed, unlock_active: unlockActive, deadline_locked: locked };
  }

  const API = {
    async apiGetPublicStatus() {
      try {
        const s = await getSettingsDoc();
        return { ok: true, maintenance: s.maintenance, marksheet_maintenance: s.marksheet_maintenance };
      } catch (err) {
        if (_isPermDenied(err)) {
          return {
            ok: true, locked: true,
            maintenance: { enabled: false, message: '' },
            marksheet_maintenance: { enabled: false, message: '' }
          };
        }
        throw err;
      }
    },

    async apiFirebaseSignOut() {
      try {
        const auth = getAuth();
        if (auth && auth.currentUser) await auth.signOut();
      } catch (_) {}
      return { ok: true };
    },

    async apiSyncUsersToFirebaseAuth(auth) {
      const { user, uDoc } = await requireAttAuth(auth, 'admin');
      const fbAuth = getAuth();
      if (!fbAuth) throw new Error('Firebase Auth SDK not loaded. Refresh and try again.');
      let created = 0, linked = 0, approved = 0, failed = 0;
      const errors = [];

      // 1. Ensure current Attendance Admin is provisioned & approved first
      const myRes = await _autoProvisionOnLogin('att', auth.username, auth.password, {
        portal: 'att', username: user.username, role: 'admin', can_approve: true, user_id: user.username
      });
      if (!myRes.ok && myRes.code === 'auth/operation-not-allowed') {
        throw new Error('Enable Email/Password sign-in in Firebase Console -> Authentication -> Sign-in method first!');
      }

      const fresh = await getUsersDoc();
      fresh.stk_users = await this._ensureStkUsers(fresh);
      const syncList = async (arr, portal, getInfo) => {
        for (const u of (arr || [])) {
          if (!u || !u.username || !u.password) continue;
          const info = getInfo(u);
          const r = await _provisionAuthUser(portal, u.username, u.password, info);
          if (r.ok) {
            if (r.status === 'created') created++; else linked++;
            if (info.approve) approved++;
            u.auth_uid = r.uid;
          } else {
            failed++;
            errors.push(`${portal}:${u.username} (${r.code || 'err'})`);
          }
        }
      };

      await syncList(fresh.att_users, 'att', (u) => ({
        portal: 'att', username: u.username, role: u.role === 'admin' ? 'admin' : 'teacher',
        can_approve: u.role === 'admin', user_id: u.username, approve: true
      }));
      await syncList(fresh.mk_users, 'mk', (u) => {
        const isAct = (u.role === 'admin' || String(u.status || 'Active').toLowerCase() === 'active');
        const canApp = (u.role === 'admin' || (Array.isArray(u.allowed_tabs) && u.allowed_tabs.includes('teachers')));
        return {
          portal: 'mk', username: u.username, role: u.role === 'admin' ? 'admin' : 'teacher',
          can_approve: canApp, user_id: u.id || u.username, approve: isAct, revoke: !isAct
        };
      });
      await syncList(fresh.stk_users, 'stk', (u) => {
        const isAct = (u.role === 'admin' || String(u.status || 'Active').toLowerCase() === 'active');
        const canApp = (u.role === 'admin' || (Array.isArray(u.allowed_tabs) && u.allowed_tabs.includes('users')));
        return {
          portal: 'stk', username: u.username, role: u.role === 'admin' ? 'admin' : 'user',
          can_approve: canApp, user_id: u.id || u.username, approve: isAct, revoke: !isAct
        };
      });

      await saveUsersDoc({ att_users: fresh.att_users, mk_users: fresh.mk_users, stk_users: fresh.stk_users || [] });
      return {
        ok: true,
        summary: { created, linked, approved, failed, errors: errors.slice(0, 8) },
        message: `Synced ${created + linked} accounts (Created: ${created}, Linked: ${linked}, Approved: ${approved}${failed ? `, Failed: ${failed}` : ''}).`
      };
    },

    async apiLogin(username, password, todayStr, yearId) {
      const authRes = await _ensureFbAuthSignIn('att', username, password);
      let uDoc;
      try {
        uDoc = await getUsersDoc();
      } catch (err) {
        if (_isPermDenied(err)) {
          return { ok: false, error: 'Invalid User ID or Password (or account not synced yet — contact School Admin).' };
        }
        throw err;
      }
      const u = (uDoc.att_users || []).find(
        (x) => String(x.username).toLowerCase() === String(username || '').trim().toLowerCase() && String(x.password) === String(password || '')
      );
      if (!u) return { ok: false, error: 'Invalid User ID or Password.' };
      if (!authRes.ok) {
        _autoProvisionOnLogin('att', u.username, password, {
          portal: 'att', username: u.username, role: u.role === 'admin' ? 'admin' : 'teacher',
          can_approve: u.role === 'admin', user_id: u.username
        }).catch(() => {});
      }
      const settings = await getSettingsDoc();
      if (settings.maintenance && settings.maintenance.enabled && u.role !== 'admin') {
        return { ok: false, maintenance: true, error: settings.maintenance.message };
      }
      const curYear = resolveYear(settings, yearId);
      const bootstrap = await buildAttBootstrap(curYear.year_id, todayStr || new Date());
      return {
        ok: true,
        user: { username: u.username, role: u.role, display_name: u.display_name },
        maintenance: settings.maintenance,
        marksheet_maintenance: settings.marksheet_maintenance,
        cleanup: u.role === 'admin' ? buildCleanupStatus(settings) : null,
        bootstrap,
        academic_years: settings.academic_years || [],
        current_year: curYear
      };
    },

    async apiGetBootstrap(auth, dateStr) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const boot = await buildAttBootstrap(curYear.year_id, dateStr);
      return {
        ok: true,
        date: boot.date,
        classes: boot.classes,
        students: boot.students,
        attendance_by_class: boot.attendance_by_class,
        academic_years: settings.academic_years || [],
        current_year: curYear
      };
    },

    async apiSetMaintenance(auth, enabled, message) {
      const { settings } = await requireAttAuth(auth, 'admin');
      settings.maintenance = {
        enabled: !!enabled,
        message: String(message || '').trim() || 'Attendance Portal is temporarily under maintenance.'
      };
      await saveSettingsDoc({ maintenance: settings.maintenance });
      return { ok: true, maintenance: settings.maintenance };
    },

    async apiSetMarksheetMaintenance(auth, enabled, message) {
      const { settings } = await requireAttAuth(auth, 'admin');
      settings.marksheet_maintenance = {
        enabled: !!enabled,
        message: String(message || '').trim() || 'Marksheet Portal is temporarily under maintenance.'
      };
      await saveSettingsDoc({ marksheet_maintenance: settings.marksheet_maintenance });
      return { ok: true, marksheet_maintenance: settings.marksheet_maintenance };
    },

    async apiChangePassword(auth, targetUsername, newPassword) {
      await requireAttAuth(auth, 'admin');
      const tUser = String(targetUsername || '').trim().toLowerCase();
      const np = String(newPassword || '').trim();
      if (np.length < 4) throw new Error('Password must be at least 4 characters.');
      const { result } = await mutateUsersDoc((uDoc) => {
        const found = (uDoc.att_users || []).find((u) => String(u.username).toLowerCase() === tUser);
        if (!found) throw new Error(`User "${targetUsername}" not found.`);
        const oldPw = found.password;
        found.password = np;
        return { patch: { att_users: uDoc.att_users }, result: { username: found.username, role: found.role, oldPw } };
      });
      await _updateAuthUserPassword('att', result.username, result.oldPw, np, {
        portal: 'att', username: result.username, role: result.role === 'admin' ? 'admin' : 'teacher',
        can_approve: result.role === 'admin', user_id: result.username, approve: true
      }).catch(() => {});
      return { ok: true, message: `Password updated for "${result.username}".` };
    },

    async apiGetClasses(auth) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const students = await getAllStudentsForYear(curYear.year_id, meta.classes);
      return { ok: true, classes: enrichClassesWithCounts(meta.classes, students) };
    },

    async apiCreateClass(auth, className, sectionName) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const cn = String(className || '').trim();
      const sn = String(sectionName || '').trim();
      if (!cn || !sn) throw new Error('Class Name and Section Name are required.');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      if (meta.classes.some((c) => c.class_name.toLowerCase() === cn.toLowerCase() && c.section_name.toLowerCase() === sn.toLowerCase())) {
        throw new Error(`Class "${cn} - ${sn}" already exists.`);
      }
      const newCls = { id: uid('CLS'), class_name: cn, section_name: sn, created_at: nowIso() };
      meta.classes.push(newCls);
      await saveYearMeta(curYear.year_id, { classes: meta.classes });
      return { ok: true, id: newCls.id, class: newCls };
    },

    async apiDeleteClass(auth, classId) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const cid = String(classId || '');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      meta.classes = meta.classes.filter((c) => c.id !== cid);
      meta.class_subjects = meta.class_subjects.filter((x) => x.class_id !== cid);
      meta.teacher_subjects = meta.teacher_subjects.filter((x) => x.class_id !== cid);
      meta.class_teachers = meta.class_teachers.filter((x) => x.class_id !== cid);
      await saveYearMeta(curYear.year_id, meta);
      await getDb().collection('bku_students').doc(`${curYear.year_id}_${cid}`).delete();
      return { ok: true };
    },

    async apiGetStudents(auth, classId, query) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      let list = await getAllStudentsForYear(curYear.year_id, meta.classes);
      if (classId && classId !== 'all') list = list.filter((s) => s.class_id === String(classId));
      const q = String(query || '').trim().toLowerCase();
      if (q) list = list.filter((s) => s.name.toLowerCase().includes(q) || s.roll_no.toLowerCase().includes(q) || s.parent_phone.toLowerCase().includes(q));
      return { ok: true, students: list };
    },

    async apiAddStudent(auth, payload) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const cid = String(payload && payload.class_id || '').trim();
      const roll = String(payload && payload.roll_no || '').trim();
      const name = String(payload && payload.name || '').trim();
      if (!cid || !roll || !name) throw new Error('Class, Roll No, and Student Name are required.');
      const list = await getClassStudentsDoc(curYear.year_id, cid);
      const newStu = {
        id: uid('STU'), roll_no: roll, name, class_id: cid,
        parent_phone: String(payload.parent_phone || '').trim(),
        gender: normalizeGender(payload.gender)
      };
      list.push(newStu);
      await saveClassStudentsDoc(curYear.year_id, cid, list);
      return { ok: true, id: newStu.id, student: newStu };
    },

    async apiUpdateStudent(auth, payload) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const sid = String(payload && payload.id || '').trim();
      const newCid = String(payload && payload.class_id || '').trim();
      if (!sid || !newCid) throw new Error('Student ID and Class are required.');
      const meta = await getYearMeta(curYear.year_id);
      const all = await getAllStudentsForYear(curYear.year_id, meta.classes);
      const existing = all.find((s) => s.id === sid);
      if (!existing) throw new Error('Student not found.');
      const updated = {
        id: sid,
        roll_no: String(payload.roll_no || existing.roll_no).trim(),
        name: String(payload.name || existing.name).trim(),
        class_id: newCid,
        parent_phone: String(payload.parent_phone !== undefined ? payload.parent_phone : existing.parent_phone).trim(),
        gender: normalizeGender(payload.gender !== undefined ? payload.gender : existing.gender)
      };
      if (existing.class_id !== newCid) {
        const oldList = (await getClassStudentsDoc(curYear.year_id, existing.class_id)).filter((x) => x.id !== sid);
        await saveClassStudentsDoc(curYear.year_id, existing.class_id, oldList);
        const destList = await getClassStudentsDoc(curYear.year_id, newCid);
        destList.push(updated);
        await saveClassStudentsDoc(curYear.year_id, newCid, destList);
      } else {
        const curList = (await getClassStudentsDoc(curYear.year_id, newCid)).map((x) => x.id === sid ? updated : x);
        await saveClassStudentsDoc(curYear.year_id, newCid, curList);
      }
      return { ok: true, student: updated };
    },

    async apiDeleteStudents(auth, ids) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const idSet = new Set((Array.isArray(ids) ? ids : []).map(String));
      if (!idSet.size) return { ok: true, deleted: 0 };
      const snap = await getDb().collection('bku_students').where('year_id', '==', curYear.year_id).get();
      const ops = [];
      let deleted = 0;
      snap.forEach((doc) => {
        const d = doc.data() || {};
        const orig = d.students || [];
        const kept = orig.filter((s) => !idSet.has(String(s.id)));
        if (kept.length !== orig.length) {
          deleted += (orig.length - kept.length);
          ops.push({ ref: doc.ref, data: { ...d, students: kept }, merge: false });
        }
      });
      if (ops.length) await commitSetBatches(ops);
      return { ok: true, deleted };
    },

    async apiBulkUploadStudents(auth, rowsPayload) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const rows = Array.isArray(rowsPayload) ? rowsPayload : [];
      if (!rows.length) throw new Error('No student rows to upload.');
      const meta = await getYearMeta(curYear.year_id);
      let clsChanged = false;
      const byClass = {};
      for (const r of rows) {
        const roll = String(r.roll_no || '').trim();
        const name = String(r.name || '').trim();
        if (!roll || !name) continue;
        let cid = String(r.class_id || '').trim();
        if (!cid && r.class_name) {
          const cn = String(r.class_name).trim();
          const sn = String(r.section_name || 'A').trim();
          let found = meta.classes.find((c) => c.class_name.toLowerCase() === cn.toLowerCase() && c.section_name.toLowerCase() === sn.toLowerCase());
          if (!found) {
            found = { id: uid('CLS'), class_name: cn, section_name: sn, created_at: nowIso() };
            meta.classes.push(found);
            clsChanged = true;
          }
          cid = found.id;
        }
        if (!cid) continue;
        if (!byClass[cid]) byClass[cid] = [];
        byClass[cid].push({
          id: uid('STU'), roll_no: roll, name, class_id: cid,
          parent_phone: String(r.parent_phone || '').trim(),
          gender: normalizeGender(r.gender)
        });
      }
      if (clsChanged) await saveYearMeta(curYear.year_id, { classes: meta.classes });
      let added = 0, skipped = 0;
      for (const cid of Object.keys(byClass)) {
        const cur = await getClassStudentsDoc(curYear.year_id, cid);
        const seenRolls = new Set(cur.map((s) => String(s.roll_no || '').trim().toLowerCase()).filter(Boolean));
        const toAdd = [];
        for (const s of byClass[cid]) {
          const rk = String(s.roll_no || '').trim().toLowerCase();
          if (rk && seenRolls.has(rk)) { skipped++; continue; }
          if (rk) seenRolls.add(rk);
          toAdd.push(s);
        }
        if (toAdd.length) {
          added += toAdd.length;
          await saveClassStudentsDoc(curYear.year_id, cid, cur.concat(toAdd));
        }
      }
      return { ok: true, added, skipped };
    },

    async apiGetAttendance(auth, classId, attDate) {
      const { settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const cid = String(classId || '');
      const dStr = normalizeDateStr(attDate);
      const stuList = await getClassStudentsDoc(curYear.year_id, cid);
      const docId = `${curYear.year_id}_${dStr}_${cid}`;
      const snap = await getDb().collection('bku_attendance').doc(docId).get();
      const savedData = snap.exists ? snap.data() : null;
      const savedMap = savedData ? (savedData.records || {}) : {};
      const students = stuList
        .slice()
        .sort((a, b) => String(a.roll_no).localeCompare(String(b.roll_no), undefined, { numeric: true }))
        .map((s) => ({
          id: s.id, roll_no: s.roll_no, name: s.name,
          present: savedMap[s.id] ? (savedMap[s.id] === 'Present') : true
        }));
      return {
        ok: true, class_id: cid, date: dStr,
        already_saved: !!savedData,
        marked_by: savedData ? (savedData.marked_by || '') : '',
        updated_at: savedData ? (savedData.updated_at || '') : '',
        status_map: savedMap,
        students
      };
    },

    async apiSaveAttendance(auth, payload) {
      const { user, settings } = await requireAttAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const cid = String(payload.class_id || '');
      const dStr = normalizeDateStr(payload.date);
      const records = payload.records || [];
      const rawMarkedBy = String(payload.marked_by || '').trim();
      if (user.role !== 'admin' && !rawMarkedBy) {
        throw new Error('Class Teacher / First Period Teacher Name is required.');
      }
      const markedBy = rawMarkedBy || user.display_name;
      if (!cid || !dStr || !records.length) throw new Error('Class, Date, and Students are required.');

      const docId = `${curYear.year_id}_${dStr}_${cid}`;
      const ref = getDb().collection('bku_attendance').doc(docId);
      const existing = await ref.get();
      if (existing.exists && user.role !== 'admin') {
        throw new Error('Attendance for this class and date is already locked. Only School Admin can edit it.');
      }

      const meta = await getYearMeta(curYear.year_id);
      const cObj = meta.classes.find((c) => c.id === cid);
      const clsLabel = cObj ? `${cObj.class_name} - ${cObj.section_name}` : cid;

      const recMap = {};
      let present = 0, absent = 0;
      records.forEach((r) => {
        const st = r.present ? 'Present' : 'Absent';
        recMap[String(r.student_id)] = st;
        if (r.present) present++; else absent++;
      });

      const savedAt = nowIso();
      await ref.set({
        year_id: curYear.year_id, date: dStr, class_id: cid,
        class_section: clsLabel, marked_by: markedBy,
        updated_at: savedAt, records: recMap
      });
      return { ok: true, present, absent, date: dStr, marked_by: markedBy, updated_at: savedAt };
    },

    async apiGetReport(auth, fromDate, toDate, classId) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const curYear = resolveYear(settings, auth.year_id);
      const fStr = normalizeDateStr(fromDate);
      const tStr = normalizeDateStr(toDate);
      const cid = String(classId || 'all');

      const meta = await getYearMeta(curYear.year_id);
      const allStudents = await getAllStudentsForYear(curYear.year_id, meta.classes);
      const students = cid === 'all' ? allStudents : allStudents.filter((s) => s.class_id === cid);

      const attSnap = await getDb().collection('bku_attendance')
        .where('year_id', '==', curYear.year_id)
        .get();

      const attMap = {};
      const datesSet = {};
      const dateAttByStu = {};
      const classAttInfo = {};
      const isSingleDate = (fStr === tStr);

      attSnap.forEach((doc) => {
        const d = doc.data() || {};
        const ad = normalizeDateStr(d.date);
        if (ad < fStr || ad > tStr) return;
        const recs = d.records || {};
        if (isSingleDate && ad === fStr) {
          let p = 0, a = 0;
          Object.keys(recs).forEach((sid) => {
            dateAttByStu[sid] = recs[sid];
            if (recs[sid] === 'Present') p++; else if (recs[sid] === 'Absent') a++;
          });
          classAttInfo[d.class_id] = { marked: true, present: p, absent: a, marked_by: d.marked_by || '' };
        }
        if (cid !== 'all' && d.class_id !== cid) return;
        datesSet[ad] = true;
        Object.keys(recs).forEach((sid) => { attMap[`${sid}|${ad}`] = recs[sid]; });
      });

      const dates = Object.keys(datesSet).sort();
      let totalPresent = 0, totalAbsent = 0;
      const summary = students.map((s) => {
        let p = 0, a = 0;
        const daily = {};
        dates.forEach((dt) => {
          const st = attMap[`${s.id}|${dt}`];
          if (st === 'Present') { p++; daily[dt] = 'P'; }
          else if (st === 'Absent') { a++; daily[dt] = 'A'; }
          else daily[dt] = '-';
        });
        const tot = p + a;
        totalPresent += p;
        totalAbsent += a;
        return {
          roll_no: s.roll_no, name: s.name, class_name: s.class_name, section_name: s.section_name,
          class_label: `${s.class_name} - ${s.section_name}`,
          present_days: p, absent_days: a, total_days: tot,
          percentage: tot > 0 ? Math.round((p / tot) * 1000) / 10 : 0,
          daily
        };
      });

      const classStatus = [];
      const dailyA4Rows = [];
      if (isSingleDate) {
        const allClasses = enrichClassesWithCounts(meta.classes, allStudents);
        const stuByClass = {};
        allStudents.forEach((st) => {
          if (!stuByClass[st.class_id]) stuByClass[st.class_id] = [];
          stuByClass[st.class_id].push(st);
        });
        allClasses.forEach((cObj) => {
          const info = classAttInfo[cObj.id];
          const cStudents = stuByClass[cObj.id] || [];
          let totBoys = 0, totGirls = 0, pBoys = 0, pGirls = 0, aBoys = 0, aGirls = 0, pTot = 0, aTot = 0;
          const absentees = [];
          cStudents.forEach((stu) => {
            if (stu.gender === 'Boy') totBoys++;
            else if (stu.gender === 'Girl') totGirls++;
            const stStatus = dateAttByStu[stu.id];
            if (stStatus === 'Present') {
              pTot++;
              if (stu.gender === 'Boy') pBoys++; else if (stu.gender === 'Girl') pGirls++;
            } else if (stStatus === 'Absent') {
              aTot++;
              if (stu.gender === 'Boy') aBoys++; else if (stu.gender === 'Girl') aGirls++;
              absentees.push(stu.name);
            }
          });
          classStatus.push({
            class_id: cObj.id,
            class_label: `${cObj.class_name} - ${cObj.section_name}`,
            student_count: cObj.student_count,
            marked: !!info,
            present: info ? info.present : 0,
            absent: info ? info.absent : 0,
            marked_by: info ? info.marked_by : ''
          });
          dailyA4Rows.push({
            class_label: `${cObj.class_name} - ${cObj.section_name}`,
            marked: !!info,
            marked_by: info ? info.marked_by : '',
            total_students: cStudents.length,
            total_boys: totBoys, total_girls: totGirls,
            present_total: pTot, present_boys: pBoys, present_girls: pGirls,
            absent_total: aTot, absent_boys: aBoys, absent_girls: aGirls,
            absentees
          });
        });
      }

      const grand = totalPresent + totalAbsent;
      return {
        ok: true, from_date: fStr, to_date: tStr, is_single_date: isSingleDate,
        class_status: classStatus, daily_a4_rows: dailyA4Rows, dates, students: summary,
        totals: {
          total_students: summary.length,
          total_working_days: dates.length,
          total_present: totalPresent,
          total_absent: totalAbsent,
          overall_percentage: grand > 0 ? Math.round((totalPresent / grand) * 1000) / 10 : 0
        }
      };
    },

    async apiGetCleanupStatus(auth) {
      const { settings } = await requireAttAuth(auth, 'admin');
      return { ok: true, cleanup: buildCleanupStatus(settings) };
    },

    async apiSetAutoClearMonthly(auth, enabled) {
      const { settings } = await requireAttAuth(auth, 'admin');
      settings.auto_clear_monthly = !!enabled;
      await saveSettingsDoc({ auto_clear_monthly: settings.auto_clear_monthly });
      return { ok: true, cleanup: buildCleanupStatus(settings) };
    },

    async apiManualClearPreviousMonths(auth) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const curYear = resolveYear(settings, auth.year_id);
      const curYm = _fmtLocalYm(new Date());
      const snap = await getDb().collection('bku_attendance').where('year_id', '==', curYear.year_id).get();
      const refsToDelete = [];
      snap.forEach((doc) => {
        const d = doc.data() || {};
        const dm = String(d.date || '').slice(0, 7);
        if (dm && /^\d{4}-\d{2}$/.test(dm) && dm < curYm) {
          refsToDelete.push(doc.ref);
        }
      });
      const deleted = refsToDelete.length;
      if (deleted > 0) await commitDeleteBatches(refsToDelete);
      settings.last_cleared_month = curYm;
      await saveSettingsDoc({ last_cleared_month: curYm });
      return { ok: true, deleted_rows: deleted, cleanup: buildCleanupStatus(settings) };
    },

    async apiGetMarksheetLinkStatus(auth) {
      await requireAttAuth(auth, 'admin');
      return { ok: true, linked: true, sheet_id: `Firebase Firestore (${FIREBASE_CONFIG.projectId})` };
    },

    async apiSetMarksheetSheetId(auth) {
      await requireAttAuth(auth, 'admin');
      const label = `Firebase Firestore (${FIREBASE_CONFIG.projectId})`;
      return { ok: true, linked: true, sheet_id: label, sheet_name: label, message: 'Firebase Firestore is already linked automatically for both Attendance & Marksheet!' };
    },

    async apiCreateAcademicYear(auth, payload) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const label = String((payload && payload.year_label) || '').trim();
      if (!label || label.length < 4) throw new Error('Please enter a valid Academic Year label (e.g. 2027-28).');
      const list = settings.academic_years || [];
      if (list.some((y) => y.year_label.toLowerCase() === label.toLowerCase())) {
        throw new Error(`Academic Year "${label}" already exists.`);
      }
      const safeId = label.replace(/[^a-zA-Z0-9_-]/g, '-');
      if (list.some((y) => String(y.year_id).toLowerCase() === safeId.toLowerCase())) {
        throw new Error(`Academic Year ID "${safeId}" already exists (conflicts with "${label}").`);
      }
      const copyStructure = !!(payload && payload.copy_structure);
      const setActive = !!(payload && payload.set_active);
      const srcYear = resolveYear(settings, auth.year_id);

      let copiedClasses = 0, copiedExams = 0, copiedSubjects = 0;
      if (copyStructure && srcYear) {
        const srcMeta = await getYearMeta(srcYear.year_id);
        await saveYearMeta(safeId, {
          classes: srcMeta.classes || [],
          exams: srcMeta.exams || [],
          subjects: srcMeta.subjects || [],
          class_subjects: srcMeta.class_subjects || [],
          teacher_subjects: [],
          class_teachers: []
        });
        copiedClasses = (srcMeta.classes || []).length;
        copiedExams = (srcMeta.exams || []).length;
        copiedSubjects = (srcMeta.subjects || []).length;
      } else {
        await saveYearMeta(safeId, { classes: [], exams: [], subjects: [], class_subjects: [], teacher_subjects: [], class_teachers: [] });
      }

      const newRec = { year_id: safeId, year_label: label, is_active: setActive, created_at: nowIso() };
      const updatedList = list.map((y) => ({ ...y, is_active: setActive ? false : y.is_active })).concat([newRec]);
      await saveSettingsDoc({
        academic_years: updatedList,
        active_year_id: setActive ? safeId : settings.active_year_id
      });
      return {
        ok: true, created_year: newRec, academic_years: updatedList,
        copied_classes: copiedClasses, copied_exams: copiedExams, copied_subjects: copiedSubjects
      };
    },

    async apiSetActiveAcademicYear(auth, yearId) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const list = settings.academic_years || [];
      if (!list.some((y) => y.year_id === yearId)) throw new Error('Academic Year not found.');
      const updated = list.map((y) => ({ ...y, is_active: y.year_id === yearId }));
      await saveSettingsDoc({ academic_years: updated, active_year_id: yearId });
      return { ok: true, academic_years: updated, current_year: updated.find((y) => y.year_id === yearId) };
    },

    // ===== MARKSHEET PORTAL APIs =====
    async apiMarksheetLogin(username, password, yearId) {
      const authRes = await _ensureFbAuthSignIn('mk', username, password);
      let uDoc;
      try {
        uDoc = await getUsersDoc();
      } catch (err) {
        if (_isPermDenied(err)) {
          if (authRes.ok && authRes.uid) {
            const pend = await _checkPendingSelfStatus('mk', authRes.uid);
            if (pend) {
              const safeP = {
                id: `REQ:${authRes.uid}`, teacher_name: pend.teacher_name || username,
                email: pend.email || '', phone: pend.phone || '',
                username: pend.username || username, role: 'teacher', role_label: '',
                allowed_tabs: null, status: 'Pending'
              };
              const emptyBoot = {
                user: safeP, classes: [], students: [], exams: [], subjects: [],
                class_subjects: [], teacher_subjects: [], class_teachers: [],
                subject_unlocks: [], teachers: [], academic_years: [], pending_approval: true
              };
              return { ok: true, pending_approval: true, user: safeP, bootstrap: emptyBoot, academic_years: [], current_year: null };
            }
          }
          return { ok: false, error: 'Invalid Marksheet Username or Password (or your account is Inactive / awaiting Admin approval).' };
        }
        throw err;
      }
      const u = (uDoc.mk_users || []).find(
        (x) => String(x.username).toLowerCase() === String(username || '').trim().toLowerCase() && String(x.password) === String(password || '')
      );
      if (!u) return { ok: false, error: 'Invalid Marksheet Username or Password.' };
      if (!authRes.ok && (u.role === 'admin' || String(u.status || 'Active').toLowerCase() === 'active')) {
        const canApp = (u.role === 'admin' || (Array.isArray(u.allowed_tabs) && u.allowed_tabs.includes('teachers')));
        _autoProvisionOnLogin('mk', u.username, password, {
          portal: 'mk', username: u.username, role: u.role === 'admin' ? 'admin' : 'teacher',
          can_approve: canApp, user_id: u.id || u.username
        }).catch(() => {});
      }
      const stLower = String(u.status || 'Active').toLowerCase();
      if (stLower !== 'active' && stLower !== 'pending' && u.role !== 'admin') {
        return { ok: false, error: 'Your account is Inactive. Contact Marksheet Admin.' };
      }
      const settings = await getSettingsDoc();
      if (settings.marksheet_maintenance && settings.marksheet_maintenance.enabled && u.role !== 'admin') {
        return { ok: false, maintenance: true, error: settings.marksheet_maintenance.message };
      }
      const curYear = resolveYear(settings, yearId);
      const safeUser = {
        id: u.id, teacher_name: u.teacher_name, email: u.email || '', phone: u.phone || '',
        username: u.username, role: u.role, role_label: u.role_label || '',
        allowed_tabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs : null,
        status: u.status || 'Active'
      };
      if (stLower === 'pending' && u.role !== 'admin') {
        const emptyBoot = {
          user: safeUser, classes: [], students: [], exams: [], subjects: [],
          class_subjects: [], teacher_subjects: [], class_teachers: [],
          subject_unlocks: [], teachers: [], academic_years: settings.academic_years || [],
          pending_approval: true
        };
        return { ok: true, pending_approval: true, user: safeUser, bootstrap: emptyBoot, academic_years: settings.academic_years || [], current_year: curYear };
      }
      const boot = await buildMkBootstrap(safeUser, curYear.year_id, settings, uDoc);
      return { ok: true, user: safeUser, bootstrap: boot, academic_years: settings.academic_years || [], current_year: curYear };
    },

    async apiMarksheetGetBootstrap(auth) {
      if (!auth || !auth.username || !auth.password) throw new Error('Marksheet login required. Please sign in again.');
      const uDoc = await getUsersDoc();
      const u = (uDoc.mk_users || []).find(
        (x) => String(x.username).toLowerCase() === String(auth.username).trim().toLowerCase() && String(x.password) === String(auth.password)
      );
      if (!u) throw new Error('Invalid Marksheet Username or Password.');
      const settings = await getSettingsDoc();
      const curYear = resolveYear(settings, auth.year_id);
      if (String(u.status || 'Active').toLowerCase() === 'pending' && u.role !== 'admin') {
        const safePending = {
          id: u.id, teacher_name: u.teacher_name, email: u.email || '', phone: u.phone || '',
          username: u.username, role: u.role, role_label: u.role_label || '',
          allowed_tabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs : null,
          status: 'Pending'
        };
        const emptyBoot = {
          user: safePending, classes: [], students: [], exams: [], subjects: [],
          class_subjects: [], teacher_subjects: [], class_teachers: [],
          subject_unlocks: [], teachers: [], academic_years: settings.academic_years || [],
          pending_approval: true
        };
        return { ok: true, pending_approval: true, user: safePending, bootstrap: emptyBoot, academic_years: settings.academic_years || [], current_year: curYear };
      }
      const { user } = await requireMkAuth(auth);
      const boot = await buildMkBootstrap(user, curYear.year_id, settings, uDoc);
      return { ok: true, user, bootstrap: boot, academic_years: settings.academic_years || [], current_year: curYear };
    },

    async apiMarksheetRegister(payload) {
      const name = String(payload && payload.teacher_name || '').trim();
      const email = String(payload && payload.email || '').trim().toLowerCase();
      const phone = String(payload && payload.phone || '').trim();
      const uname = String(payload && payload.username || '').trim();
      const pwd = String(payload && payload.password || '').trim();
      if (!name || !uname || pwd.length < 4) throw new Error('Teacher Name, Username, and Password (4+ chars) are required.');

      // V100: Secure Self-Registration via Firebase Auth + write-only bku_signup_requests queue
      const fbAuth = getAuth();
      let queued = false;
      let fallbackLegacy = !fbAuth;
      if (fbAuth) {
        const authEmail = _fbAuthEmail('mk', uname);
        let signedInTemp = false;
        try {
          const cred = await fbAuth.createUserWithEmailAndPassword(authEmail, _fbAuthPass(pwd));
          signedInTemp = true;
          const newUid = cred && cred.user ? cred.user.uid : '';
          if (newUid) {
            await getDb().collection('bku_signup_requests').doc(newUid).set({
              uid: newUid, portal: 'mk', teacher_name: name, email, phone,
              username: uname, password: pwd, role: 'teacher', status: 'Pending', created_at: nowIso()
            });
            queued = true;
          }
        } catch (authErr) {
          const code = String((authErr && authErr.code) || '');
          if (code === 'auth/email-already-in-use') {
            throw new Error(`Username "${uname}" is already taken.`);
          }
          if (code === 'auth/operation-not-allowed') {
            fallbackLegacy = true;
          } else {
            throw new Error('Could not submit signup request: ' + (authErr.message || code || 'please try again.'));
          }
        } finally {
          if (signedInTemp) {
            try { await fbAuth.signOut(); } catch (_) {}
          }
        }
      }
      if (!queued && fallbackLegacy) {
        await mutateUsersDoc((uDoc) => {
          if ((uDoc.mk_users || []).some((u) => String(u.username).toLowerCase() === uname.toLowerCase())) {
            throw new Error(`Username "${uname}" is already taken.`);
          }
          const newU = {
            id: uid('MKU'), teacher_name: name, email, phone,
            username: uname, password: pwd, role: 'teacher', status: 'Pending', created_at: nowIso()
          };
          uDoc.mk_users.push(newU);
          return { patch: { mk_users: uDoc.mk_users } };
        });
      }
      return {
        ok: true,
        pending_approval: true,
        username: uname,
        teacher_name: name,
        message: 'Your Request has been submitted. Please wait for admin approval. Otherwise meet Mr.Kalirajan'
      };
    },

    async apiMarksheetSendForgotOtp(email) {
      throw new Error('In Firebase Spark Free Edition, please ask Marksheet Admin to reset your password instantly from Teachers Control → ✏️ Edit Credentials.');
    },

    async apiMarksheetResetPassword() {
      throw new Error('Please ask Marksheet Admin to reset your password from Teachers Control → ✏️ Edit Credentials.');
    },

    async apiMarksheetAdminUpdateSelfSecurity(auth, newPassword, recoveryPin) {
      const { user } = await requireMkAuth(auth, 'admin');
      const np = String(newPassword || '').trim();
      const pin = String(recoveryPin || '').trim();
      if (!np && !pin) throw new Error('Enter a New Password or a Secret Recovery PIN.');
      if (np && np.length < 4) throw new Error('New Password must be at least 4 characters.');
      if (pin && (pin.length < 4 || pin.length > 12)) throw new Error('Recovery PIN must be 4 to 12 characters.');
      const { result: secRes } = await mutateUsersDoc((uDoc) => {
        const idx = uDoc.mk_users.findIndex((u) => u.id === user.id || u.role === 'admin');
        if (idx === -1) throw new Error('Marksheet Admin account not found.');
        const target = uDoc.mk_users[idx];
        const oldPw = target.password;
        if (np) target.password = np;
        if (pin) target.recovery_pin = pin;
        return { patch: { mk_users: uDoc.mk_users }, result: { hasPin: Boolean(target.recovery_pin), username: target.username, id: target.id, oldPw } };
      });
      if (np) {
        await _updateAuthUserPassword('mk', secRes.username, secRes.oldPw, np, {
          portal: 'mk', username: secRes.username, role: 'admin', can_approve: true, user_id: secRes.id, approve: true
        }).catch(() => {});
      }
      return {
        ok: true,
        has_recovery_pin: secRes.hasPin,
        message: 'Marksheet Admin password / recovery PIN updated successfully.'
      };
    },

    async apiMarksheetRecoverAdminPassword(username, recoveryPin, newPassword) {
      const uname = String(username || '').trim().toLowerCase();
      const pin = String(recoveryPin || '').trim();
      const np = String(newPassword || '').trim();
      if (!uname || !pin || !np) throw new Error('Enter Admin Username, Secret Recovery PIN, and New Password.');
      if (np.length < 4) throw new Error('New Password must be at least 4 characters.');
      // V100: Rate limit recovery PIN (max 5 failed attempts -> 15 min lockout)
      const rlKey = 'bku_pin_rl_v1';
      let rl = { fails: 0, lockUntil: 0 };
      try { rl = JSON.parse(localStorage.getItem(rlKey) || '{}') || rl; } catch (_) {}
      if (rl.lockUntil && Date.now() < rl.lockUntil) {
        const mins = Math.ceil((rl.lockUntil - Date.now()) / 60000);
        throw new Error(`Too many incorrect PIN attempts. Try again in ${mins} minute(s).`);
      }
      let outRes;
      try {
        outRes = await mutateUsersDoc((uDoc) => {
          const idx = (uDoc.mk_users || []).findIndex((u) => u.role === 'admin' && String(u.username || '').trim().toLowerCase() === uname);
          if (idx === -1) throw new Error('Marksheet Admin username not found.');
          const target = uDoc.mk_users[idx];
          if (!target.recovery_pin) {
            throw new Error('Recovery PIN is not set yet. Reset password via Firebase Console.');
          }
          if (String(target.recovery_pin).trim() !== pin) {
            throw new Error('Incorrect Secret Recovery PIN.');
          }
          const oldPw = target.password;
          target.password = np;
          return { patch: { mk_users: uDoc.mk_users }, result: { username: target.username, id: target.id, oldPw } };
        });
      } catch (err) {
        if (_isPermDenied(err)) {
          throw new Error('Database is security-locked. Reset Marksheet Admin password from Attendance Admin or Firebase Console -> Authentication.');
        }
        if (String(err.message || '').includes('Incorrect Secret Recovery PIN')) {
          rl.fails = (Number(rl.fails) || 0) + 1;
          if (rl.fails >= 5) { rl.lockUntil = Date.now() + 15 * 60 * 1000; rl.fails = 0; }
          try { localStorage.setItem(rlKey, JSON.stringify(rl)); } catch (_) {}
        }
        throw err;
      }
      try { localStorage.removeItem(rlKey); } catch (_) {}
      if (outRes && outRes.result) {
        await _updateAuthUserPassword('mk', outRes.result.username, outRes.result.oldPw, np, {
          portal: 'mk', username: outRes.result.username, role: 'admin', can_approve: true, user_id: outRes.result.id, approve: true
        }).catch(() => {});
      }
      return { ok: true, message: 'Admin password reset successfully! You can now sign in with your new password.' };
    },

    async apiMarksheetCreateSubject(auth, subjectName) {
      return API.apiMarksheetBulkCreateSubjects(auth, subjectName);
    },

    async apiMarksheetBulkCreateSubjects(auth, rawText) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const parts = Array.isArray(rawText)
        ? rawText.map((x) => String(x || '').trim())
        : String(rawText || '').split(/[\n,;]+/).map((x) => x.trim());
      const cleanParts = parts.filter(Boolean);
      if (!cleanParts.length) throw new Error('Enter at least one Subject Name.');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const existing = new Set((meta.subjects || []).map((s) => s.name.toLowerCase()));
      let maxOrd = (meta.subjects || []).reduce((m, s) => Math.max(m, Number(s.sort_order) || 0), 0);
      let added = 0, skipped = 0;
      cleanParts.forEach((name) => {
        if (existing.has(name.toLowerCase())) { skipped++; return; }
        existing.add(name.toLowerCase());
        maxOrd++;
        meta.subjects.push({ id: uid('SUB'), name, sort_order: maxOrd, created_at: nowIso() });
        added++;
      });
      await saveYearMeta(curYear.year_id, { subjects: meta.subjects });
      return { ok: true, added, skipped, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetSaveSubjectOrder(auth, orderedIds) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const rankMap = {};
      (orderedIds || []).forEach((id, i) => { rankMap[String(id)] = i + 1; });
      let next = (orderedIds || []).length + 1;
      meta.subjects.forEach((s) => { s.sort_order = rankMap[s.id] || (next++); });
      meta.subjects.sort((a, b) => a.sort_order - b.sort_order);
      await saveYearMeta(curYear.year_id, { subjects: meta.subjects });
      return { ok: true, message: 'Subject display order saved!', bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetDeleteSubject(auth, subjectId) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const sid = String(subjectId || '');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      meta.subjects = meta.subjects.filter((s) => s.id !== sid);
      meta.class_subjects = meta.class_subjects.filter((x) => x.subject_id !== sid);
      meta.teacher_subjects = meta.teacher_subjects.filter((x) => x.subject_id !== sid);
      await saveYearMeta(curYear.year_id, meta);
      return { ok: true, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetCreateExam(auth, examName, maxMarks, passMarks, classIds, subjectIds, deadlineAt) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const name = String(examName || '').trim();
      if (!name) throw new Error('Exam Name is required.');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      if (meta.exams.some((e) => e.name.toLowerCase() === name.toLowerCase())) {
        throw new Error(`Exam "${name}" already exists.`);
      }
      let cleanDl = '';
      if (deadlineAt && String(deadlineAt).trim()) {
        const dt = new Date(String(deadlineAt).trim());
        if (!isNaN(dt.getTime())) cleanDl = dt.toISOString();
      }
      const newEx = {
        id: uid('EXM'), name,
        max_marks: Number(maxMarks) || 100,
        pass_marks: (passMarks !== undefined && passMarks !== null && passMarks !== '') ? Number(passMarks) : 40,
        deadline_at: cleanDl,
        class_ids: Array.isArray(classIds) ? classIds.map(String) : [],
        subject_ids: Array.isArray(subjectIds) ? subjectIds.map(String) : [],
        created_at: nowIso()
      };
      meta.exams.push(newEx);
      await saveYearMeta(curYear.year_id, { exams: meta.exams });
      return { ok: true, id: newEx.id, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetUpdateExamDeadline(auth, examId, deadlineAt) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const eid = String(examId || '').trim();
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const ex = meta.exams.find((e) => e.id === eid);
      if (!ex) throw new Error('Exam not found.');
      let cleanDl = '';
      if (deadlineAt && String(deadlineAt).trim()) {
        const dt = new Date(String(deadlineAt).trim());
        if (isNaN(dt.getTime())) throw new Error('Invalid deadline date & time.');
        cleanDl = dt.toISOString();
      }
      ex.deadline_at = cleanDl;
      await saveYearMeta(curYear.year_id, { exams: meta.exams });
      return { ok: true, deadline_at: cleanDl, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetToggleSubjectUnlock(auth, examId, classId, subjectId, enabled) {
      const { user, settings, uDoc } = await requireMkAuth(auth);
      const eid = String(examId || '').trim();
      const cid = String(classId || '').trim();
      const sid = String(subjectId || '').trim();
      if (!eid || !cid || !sid) throw new Error('Exam, Class, and Subject are required.');
      const curYear = resolveYear(settings, auth.year_id);
      const wantEnabled = !!enabled;
      const hasUnlockPerm = Array.isArray(user.allowed_tabs) && (user.allowed_tabs.includes('classsheet') || user.allowed_tabs.includes('teachers'));
      await mutateYearMeta(curYear.year_id, (meta) => {
        if (user.role !== 'admin' && !hasUnlockPerm) {
          const ctRec = meta.class_teachers.find((ct) => ct.class_id === cid);
          if (!ctRec || ctRec.teacher_id !== user.id) {
            throw new Error('Only the assigned Class Teacher or Marksheet Admin can enable/disable subjects.');
          }
          const assignedList = meta.teacher_subjects.filter((ts) => ts.class_id === cid && ts.subject_id === sid);
          if (!assignedList.length || assignedList.some((a) => a.teacher_id === user.id)) {
            throw new Error('You handle this subject as Class Teacher. Please ask Marksheet Admin to enable/unlock it for you.');
          }
        }
        const unlocks = (meta.subject_unlocks || []).slice();
        const idx = unlocks.findIndex((u) => u.exam_id === eid && u.class_id === cid && u.subject_id === sid);
        const rec = { exam_id: eid, class_id: cid, subject_id: sid, enabled: wantEnabled, updated_by: user.teacher_name, updated_at: nowIso() };
        if (idx >= 0) unlocks[idx] = rec; else unlocks.push(rec);
        return { patch: { subject_unlocks: unlocks } };
      });
      return { ok: true, enabled: wantEnabled, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetDeleteExam(auth, examId) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const eid = String(examId || '');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      meta.exams = meta.exams.filter((e) => e.id !== eid);
      meta.class_subjects = meta.class_subjects.filter((x) => x.exam_id !== eid);
      await saveYearMeta(curYear.year_id, meta);
      return { ok: true, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetSaveClassSubjectGrid(auth, examId, gridRows) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const targetEx = String(examId || 'ALL').trim() || 'ALL';
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const clsMap = {};
      meta.classes.forEach((c) => { clsMap[c.id] = `${c.class_name} - ${c.section_name}`; });
      const subMap = {};
      meta.subjects.forEach((s) => { subMap[s.id] = s.name; });

      const kept = (meta.class_subjects || []).filter((cs) => (cs.exam_id || 'ALL') !== targetEx);
      const added = [];
      let savedClasses = 0;
      (Array.isArray(gridRows) ? gridRows : []).forEach((row) => {
        const cid = String(row.class_id || '').trim();
        const sids = Array.isArray(row.subject_ids) ? row.subject_ids : [];
        if (!cid || !sids.length) return;
        const seen = new Set();
        let ord = 0;
        sids.forEach((sidRaw) => {
          const sid = String(sidRaw || '').trim();
          if (!sid || !subMap[sid] || seen.has(sid)) return;
          seen.add(sid);
          ord++;
          added.push({
            id: uid('CS'), class_id: cid, class_section: clsMap[cid] || cid,
            subject_id: sid, subject_name: subMap[sid],
            exam_id: targetEx, sort_order: ord, created_at: nowIso()
          });
        });
        if (ord > 0) savedClasses++;
      });

      meta.class_subjects = kept.concat(added);
      await saveYearMeta(curYear.year_id, { class_subjects: meta.class_subjects });
      return {
        ok: true, saved_classes: savedClasses, saved_mappings: added.length,
        bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc)
      };
    },

    async apiMarksheetAssignClassSubjects(auth, classIds, subjectIds) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const clsMap = {}; meta.classes.forEach((c) => { clsMap[c.id] = `${c.class_name} - ${c.section_name}`; });
      const subMap = {}; meta.subjects.forEach((s) => { subMap[s.id] = s.name; });
      const existing = new Set((meta.class_subjects || []).map((x) => `${x.class_id}||${x.subject_id}||${x.exam_id || 'ALL'}`));
      let added = 0;
      (classIds || []).forEach((cid) => {
        (subjectIds || []).forEach((sid, idx) => {
          const k = `${cid}||${sid}||ALL`;
          if (existing.has(k)) return;
          existing.add(k);
          meta.class_subjects.push({
            id: uid('CS'), class_id: String(cid), class_section: clsMap[cid] || cid,
            subject_id: String(sid), subject_name: subMap[sid] || sid,
            exam_id: 'ALL', sort_order: idx + 1, created_at: nowIso()
          });
          added++;
        });
      });
      await saveYearMeta(curYear.year_id, { class_subjects: meta.class_subjects });
      return { ok: true, added, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetRemoveClassSubject(auth, mappingId) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      meta.class_subjects = meta.class_subjects.filter((x) => x.id !== String(mappingId));
      await saveYearMeta(curYear.year_id, { class_subjects: meta.class_subjects });
      return { ok: true, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    
    // ===== V92: Senior Rules (Merged Elective Subjects like VI-SUBJECT + Student Department Groups) =====
    async apiMarksheetGetSeniorRules(auth) {
      const { user, settings } = await requireMkAuth(auth, 'setup');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      return {
        ok: true,
        academic_year: curYear.year_label,
        year_id: curYear.year_id,
        merged_subjects: meta.merged_subjects || [],
        student_groups: meta.student_groups || {},
        classes: (meta.classes || []).map((c) => ({ id: c.id, class_name: c.class_name, section_name: c.section_name })),
        subjects: (meta.subjects || []).slice().sort((a, b) => (a.sort_order || 0) - (b.sort_order || 0)).map((s) => ({ id: s.id, name: s.name }))
      };
    },

    async apiMarksheetSaveSeniorRules(auth, payload) {
      const { user, settings } = await requireMkAuth(auth, 'setup');
      const curYear = resolveYear(settings, auth.year_id);
      const p = payload && typeof payload === 'object' ? payload : {};
      const ref = getDb().collection('bku_years').doc(String(curYear.year_id));
      const updates = { updated_at: nowIso() };
      if (Array.isArray(p.merged_subjects)) {
        updates.merged_subjects = p.merged_subjects
          .map((r) => ({
            id: String((r && r.id) || ('ms_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6))).trim().slice(0, 60),
            label: String((r && r.label) || '').trim().slice(0, 40),
            source_subject_ids: Array.isArray(r && r.source_subject_ids)
              ? Array.from(new Set(r.source_subject_ids.map((x) => String(x || '').trim()).filter(Boolean)))
              : [],
            class_ids: Array.isArray(r && r.class_ids)
              ? Array.from(new Set(r.class_ids.map((x) => String(x || '').trim()).filter(Boolean)))
              : []
          }))
          .filter((r) => r.label && r.source_subject_ids.length >= 1);
      }
      if (p.student_groups && typeof p.student_groups === 'object') {
        const cleanGrp = {};
        Object.keys(p.student_groups).forEach((sid) => {
          const val = String(p.student_groups[sid] || '').trim().slice(0, 40);
          if (sid && val && val.toLowerCase() !== 'main') cleanGrp[String(sid).trim()] = val;
        });
        updates.student_groups = cleanGrp;
      }
      await ref.set(updates, { merge: true });
      return {
        ok: true,
        merged_subjects: updates.merged_subjects,
        student_groups: updates.student_groups
      };
    },

    async apiMarksheetGetClassStudents(auth, classId) {
      const { user, settings } = await requireMkAuth(auth, 'setup');
      const curYear = resolveYear(settings, auth.year_id);
      const cid = String(classId || '').trim();
      if (!cid) return { ok: true, students: [] };
      const list = await getClassStudentsDoc(curYear.year_id, cid);
      return {
        ok: true,
        students: list
          .slice()
          .sort((a, b) => String(a.roll_no).localeCompare(String(b.roll_no), undefined, { numeric: true }))
          .map((s) => ({ id: s.id, roll_no: s.roll_no, name: s.name }))
      };
    },

    async apiMarksheetSaveWingConfig(auth, wingConfig) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'setup');
      const curYear = resolveYear(settings, auth.year_id);
      const raw = wingConfig && typeof wingConfig === 'object' ? wingConfig : {};
      const cleanWings = Array.isArray(raw.wings) && raw.wings.length
        ? raw.wings.map((w) => ({
            id: String(w.id || '').trim().slice(0, 40),
            name: String(w.name || '').trim().slice(0, 60),
            categories: Array.isArray(w.categories)
              ? Array.from(new Set(w.categories.map((c) => String(c || '').trim().slice(0, 40)).filter(Boolean)))
              : []
          })).filter((w) => w.id && w.name)
        : [];
      const cleanClassWings = {};
      if (raw.class_wings && typeof raw.class_wings === 'object') {
        Object.keys(raw.class_wings).forEach((cid) => {
          const wid = String(raw.class_wings[cid] || '').trim();
          if (cid && wid) cleanClassWings[String(cid)] = wid;
        });
      }
      const cleanRules = Array.isArray(raw.exam_rules)
        ? raw.exam_rules.map((r) => ({
            id: String(r.id || uid('WR')).trim(),
            exam_id: String(r.exam_id || '').trim(),
            wing_id: String(r.wing_id || '').trim(),
            category: String(r.category || '').trim().slice(0, 40),
            allowed_presets: Array.isArray(r.allowed_presets)
              ? Array.from(new Set(r.allowed_presets.map((p) => String(p || '').trim()).filter(Boolean)))
              : [],
            calc_method: String(r.calc_method || 'standard').trim(),
            default_total: String(r.default_total || 'auto').trim(),
            grade_scale: String(r.grade_scale || 'default_oe').trim(),
            updated_at: nowIso()
          })).filter((r) => r.exam_id && r.wing_id && r.category && r.allowed_presets.length > 0)
        : [];
      const clean = {
        wings: cleanWings,
        class_wings: cleanClassWings,
        exam_rules: cleanRules,
        filter_enabled: Boolean(raw.filter_enabled),
        updated_by: user.teacher_name || user.username || 'Admin',
        updated_at: nowIso()
      };
      await saveYearMeta(curYear.year_id, { wing_config: clean });
      return { ok: true, wing_config: clean, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetTeacherAddSubject(auth, classId, subjectId) {
      const { user, settings, uDoc } = await requireMkAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const cid = String(classId || ''), sid = String(subjectId || '');
      await mutateYearMeta(curYear.year_id, (meta) => {
        const cObj = meta.classes.find((c) => c.id === cid);
        const sObj = meta.subjects.find((s) => s.id === sid);
        const sNameUp = String((sObj && sObj.name) || sid).trim().toUpperCase();
        const isReadingSub = sNameUp === 'ENG READING' || sNameUp === 'TAM READING' || sNameUp === 'HIN READING' || sNameUp.includes('READING');
        const maxTeachers = isReadingSub ? 2 : 1;
        const existingList = meta.teacher_subjects.filter((t) => t.class_id === cid && t.subject_id === sid);
        if (existingList.some((t) => t.teacher_id === user.id)) {
          throw new Error('You already handle this subject for this class.');
        }
        if (existingList.length >= maxTeachers) {
          const names = existingList.map((t) => t.teacher_name).join(', ');
          throw new Error(isReadingSub
            ? `Already assigned to 2 teachers (${names}). Maximum 2 teachers allowed for Reading subjects.`
            : `Already assigned to ${names}.`);
        }
        meta.teacher_subjects.push({
          id: uid('TS'), teacher_id: user.id, teacher_username: user.username, teacher_name: user.teacher_name,
          class_id: cid, class_section: cObj ? `${cObj.class_name} - ${cObj.section_name}` : cid,
          subject_id: sid, subject_name: sObj ? sObj.name : sid, created_at: nowIso()
        });
        return { patch: { teacher_subjects: meta.teacher_subjects } };
      });
      return { ok: true, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetTeacherRemoveSubject(auth, mappingId) {
      const { user, settings, uDoc } = await requireMkAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      await mutateYearMeta(curYear.year_id, (meta) => {
        const item = meta.teacher_subjects.find((t) => t.id === String(mappingId));
        if (!item) throw new Error('Assignment not found.');
        if (user.role !== 'admin' && item.teacher_id !== user.id) throw new Error('Cannot remove another teacher assignment.');
        const nextTs = meta.teacher_subjects.filter((t) => t.id !== String(mappingId));
        return { patch: { teacher_subjects: nextTs } };
      });
      return { ok: true, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetAssignClassTeacher(auth, classId, action) {
      const { user, settings, uDoc } = await requireMkAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const cid = String(classId || '');
      const act = String(action || 'assign');
      await mutateYearMeta(curYear.year_id, (meta) => {
        const existingIdx = meta.class_teachers.findIndex((ct) => ct.class_id === cid);
        if (act === 'remove') {
          if (existingIdx !== -1) {
            if (user.role !== 'admin' && meta.class_teachers[existingIdx].teacher_id !== user.id) {
              throw new Error('Only the assigned Class Teacher or Admin can remove this assignment.');
            }
            meta.class_teachers.splice(existingIdx, 1);
          }
        } else {
          if (existingIdx !== -1 && meta.class_teachers[existingIdx].teacher_id !== user.id && user.role !== 'admin') {
            throw new Error(`Already assigned to ${meta.class_teachers[existingIdx].teacher_name}.`);
          }
          const cObj = meta.classes.find((c) => c.id === cid);
          const rec = {
            class_id: cid, class_section: cObj ? `${cObj.class_name} - ${cObj.section_name}` : cid,
            teacher_id: user.id, teacher_username: user.username, teacher_name: user.teacher_name, updated_at: nowIso()
          };
          if (existingIdx !== -1) meta.class_teachers[existingIdx] = rec; else meta.class_teachers.push(rec);
        }
        return { patch: { class_teachers: meta.class_teachers } };
      });
      return { ok: true, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetAdminManageUser(auth, targetId, action, newPassword) {
      const { user, settings } = await requireMkAuth(auth, 'teachers');
      const curYear = resolveYear(settings, auth.year_id);
      const tStr = String(targetId || '');

      // V100: Handle pending self-registration queue items (REQ:<authUid>)
      if (tStr.startsWith('REQ:')) {
        const reqUid = tStr.slice(4);
        const reqRef = getDb().collection('bku_signup_requests').doc(reqUid);
        const reqSnap = await reqRef.get();
        if (!reqSnap.exists) throw new Error('Pending signup request not found or already processed.');
        const rq = reqSnap.data() || {};
        if (action === 'delete') {
          await reqRef.delete();
          await _revokeApprovedUid(reqUid);
          const freshU = await getUsersDoc();
          return { ok: true, message: 'Pending signup request rejected & removed.', bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, freshU) };
        }
        if (action === 'approve') {
          const newId = uid('MKU');
          const { uDoc: freshUDoc } = await mutateUsersDoc((uDoc) => {
            if ((uDoc.mk_users || []).some((u) => String(u.username || '').toLowerCase() === String(rq.username || '').toLowerCase())) {
              throw new Error(`Username "${rq.username}" already exists.`);
            }
            uDoc.mk_users.push({
              id: newId, auth_uid: reqUid, teacher_name: rq.teacher_name || rq.username,
              email: rq.email || '', phone: rq.phone || '',
              username: rq.username, password: rq.password, role: 'teacher',
              role_label: '', allowed_tabs: null, status: 'Active', created_at: rq.created_at || nowIso()
            });
            return { patch: { mk_users: uDoc.mk_users } };
          });
          await _setApprovedUid(reqUid, { portal: 'mk', username: rq.username, role: 'teacher', can_approve: false, user_id: newId });
          await reqRef.delete().catch(() => {});
          return { ok: true, message: `${rq.teacher_name || rq.username} approved & activated!`, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, freshUDoc) };
        }
        throw new Error('Approve or Delete this pending request first.');
      }

      if (action === 'reset_password') {
        const np = String(newPassword || '').trim();
        if (np.length < 4) throw new Error('New password must be at least 4 characters.');
      }
      const { uDoc: freshUDoc, result } = await mutateUsersDoc((uDoc) => {
        const idx = uDoc.mk_users.findIndex((u) => u.id === tStr);
        if (idx === -1) throw new Error('Teacher account not found.');
        const target = uDoc.mk_users[idx];
        if (action === 'delete') {
          if (target.role === 'admin') throw new Error('Cannot delete Marksheet Admin account.');
          const delId = target.id;
          const delUid = target.auth_uid || '';
          uDoc.mk_users.splice(idx, 1);
          return { patch: { mk_users: uDoc.mk_users }, result: { deletedId: delId, revokeUid: delUid, msg: 'Teacher account deleted.' } };
        }
        if (action === 'approve') {
          target.status = 'Active';
          return { patch: { mk_users: uDoc.mk_users }, result: { approveUser: { ...target }, msg: `${target.teacher_name} approved & activated!` } };
        }
        if (action === 'toggle_status') {
          if (target.role === 'admin') throw new Error('Cannot deactivate Marksheet Admin account.');
          target.status = (String(target.status || 'Active').toLowerCase() === 'active') ? 'Inactive' : 'Active';
          const isAct = target.status === 'Active';
          return {
            patch: { mk_users: uDoc.mk_users },
            result: {
              approveUser: isAct ? { ...target } : null,
              revokeUid: isAct ? '' : (target.auth_uid || ''),
              msg: `Teacher status set to ${target.status}.`
            }
          };
        }
        if (action === 'reset_password') {
          const oldPw = target.password;
          target.password = String(newPassword || '').trim();
          return { patch: { mk_users: uDoc.mk_users }, result: { pwdSync: { ...target, oldPw }, msg: `Password reset for ${target.teacher_name}.` } };
        }
        throw new Error('Unknown action.');
      });
      if (result && result.revokeUid) await _revokeApprovedUid(result.revokeUid);
      if (result && result.approveUser) {
        const au = result.approveUser;
        const canApp = (au.role === 'admin' || (Array.isArray(au.allowed_tabs) && au.allowed_tabs.includes('teachers')));
        const pr = await _provisionAuthUser('mk', au.username, au.password, {
          portal: 'mk', username: au.username, role: au.role === 'admin' ? 'admin' : 'teacher', can_approve: canApp, user_id: au.id, approve: true
        }).catch(() => null);
        if (pr && pr.ok && pr.uid && !au.auth_uid) {
          await mutateUsersDoc((ud) => {
            const f = ud.mk_users.find((x) => x.id === au.id);
            if (f) f.auth_uid = pr.uid;
            return { patch: { mk_users: ud.mk_users } };
          }).catch(() => {});
        }
      }
      if (result && result.pwdSync) {
        const ps = result.pwdSync;
        const canApp = (ps.role === 'admin' || (Array.isArray(ps.allowed_tabs) && ps.allowed_tabs.includes('teachers')));
        await _updateAuthUserPassword('mk', ps.username, ps.oldPw, ps.password, {
          portal: 'mk', username: ps.username, role: ps.role === 'admin' ? 'admin' : 'teacher', can_approve: canApp, user_id: ps.id, approve: true
        }).catch(() => {});
      }
      if (result && result.deletedId) {
        await mutateYearMeta(curYear.year_id, (meta) => ({
          patch: {
            teacher_subjects: meta.teacher_subjects.filter((t) => t.teacher_id !== result.deletedId),
            class_teachers: meta.class_teachers.filter((ct) => ct.teacher_id !== result.deletedId)
          }
        }));
      }
      return { ok: true, message: result.msg, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, freshUDoc) };
    },

    async apiMarksheetAdminCreateTeacher(auth, payload) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'teachers');
      const curYear = resolveYear(settings, auth.year_id);
      const name = String(payload && payload.teacher_name || '').trim();
      const uname = String(payload && payload.username || '').trim();
      const pwd = String(payload && payload.password || '').trim();
      if (!name || !uname || pwd.length < 4) throw new Error('Name, Username, and Password (4+ chars) are required.');
      const rawTabs = Array.isArray(payload.allowed_tabs) ? payload.allowed_tabs.map((t) => String(t).trim()).filter(Boolean) : null;
      const newId = uid('MKU');
      const canApp = Boolean(rawTabs && rawTabs.includes('teachers'));
      const provRes = await _provisionAuthUser('mk', uname, pwd, {
        portal: 'mk', username: uname, role: 'teacher', can_approve: canApp, user_id: newId, approve: true
      }).catch(() => null);
      const { uDoc: freshUDoc } = await mutateUsersDoc((ud) => {
        if (ud.mk_users.some((u) => String(u.username || '').toLowerCase() === uname.toLowerCase())) {
          throw new Error(`Username "${uname}" already exists.`);
        }
        ud.mk_users.push({
          id: newId, auth_uid: (provRes && provRes.ok) ? provRes.uid : '', teacher_name: name,
          email: String(payload.email || '').trim().toLowerCase(),
          phone: String(payload.phone || '').trim(),
          username: uname, password: pwd, role: 'teacher',
          role_label: String(payload.role_label || '').trim(),
          allowed_tabs: (rawTabs && rawTabs.length) ? rawTabs : null,
          status: 'Active', created_at: nowIso()
        });
        return { patch: { mk_users: ud.mk_users } };
      });
      return { ok: true, message: `Teacher "${name}" created.`, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, freshUDoc) };
    },

    async apiMarksheetAdminUpdateTeacher(auth, payload) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'teachers');
      const curYear = resolveYear(settings, auth.year_id);
      const tid = String(payload && payload.id || '');
      const newPw = String(payload.new_password !== undefined ? payload.new_password : (payload.password !== undefined ? payload.password : '')).trim();
      if (newPw && newPw.length < 4) {
        throw new Error('New password must be at least 4 characters (or leave blank to keep current password).');
      }
      const { uDoc: freshUDoc, result: updatedInfo } = await mutateUsersDoc((ud) => {
        const target = ud.mk_users.find((u) => u.id === tid);
        if (!target) throw new Error('Teacher not found.');
        const newUname = String(payload.username || target.username).trim();
        if (ud.mk_users.some((u) => u.id !== tid && String(u.username || '').toLowerCase() === newUname.toLowerCase())) {
          throw new Error(`Username "${newUname}" is already used.`);
        }
        target.teacher_name = String(payload.teacher_name || target.teacher_name).trim();
        target.email = String(payload.email !== undefined ? payload.email : target.email).trim().toLowerCase();
        target.phone = String(payload.phone !== undefined ? payload.phone : target.phone).trim();
        const oldUname = target.username;
        const oldPw = target.password;
        target.username = newUname;
        if (newPw.length >= 4) target.password = newPw;
        if (payload.role_label !== undefined) target.role_label = String(payload.role_label || '').trim();
        if (payload.allowed_tabs !== undefined) {
          const rawTabs = Array.isArray(payload.allowed_tabs) ? payload.allowed_tabs.map((t) => String(t).trim()).filter(Boolean) : null;
          target.allowed_tabs = (rawTabs && rawTabs.length) ? rawTabs : null;
        }
        return {
          patch: { mk_users: ud.mk_users },
          result: {
            name: target.teacher_name, username: target.username, oldUname, oldPw,
            finalPw: target.password, role: target.role, auth_uid: target.auth_uid || '',
            can_approve: (target.role === 'admin' || (Array.isArray(target.allowed_tabs) && target.allowed_tabs.includes('teachers'))),
            active: (target.role === 'admin' || String(target.status || 'Active').toLowerCase() === 'active')
          }
        };
      });
      if (updatedInfo.active) {
        if (updatedInfo.oldUname.toLowerCase() !== updatedInfo.username.toLowerCase()) {
          if (updatedInfo.auth_uid) await _revokeApprovedUid(updatedInfo.auth_uid);
          const pr = await _provisionAuthUser('mk', updatedInfo.username, updatedInfo.finalPw, {
            portal: 'mk', username: updatedInfo.username, role: updatedInfo.role === 'admin' ? 'admin' : 'teacher',
            can_approve: updatedInfo.can_approve, user_id: tid, approve: true
          }).catch(() => null);
          if (pr && pr.ok && pr.uid) {
            await mutateUsersDoc((ud) => {
              const f = ud.mk_users.find((x) => x.id === tid);
              if (f) f.auth_uid = pr.uid;
              return { patch: { mk_users: ud.mk_users } };
            }).catch(() => {});
          }
        } else if (newPw.length >= 4) {
          await _updateAuthUserPassword('mk', updatedInfo.username, updatedInfo.oldPw, updatedInfo.finalPw, {
            portal: 'mk', username: updatedInfo.username, role: updatedInfo.role === 'admin' ? 'admin' : 'teacher',
            can_approve: updatedInfo.can_approve, user_id: tid, approve: true
          }).catch(() => {});
        } else if (updatedInfo.auth_uid) {
          await _setApprovedUid(updatedInfo.auth_uid, {
            portal: 'mk', username: updatedInfo.username, role: updatedInfo.role === 'admin' ? 'admin' : 'teacher',
            can_approve: updatedInfo.can_approve, user_id: tid
          });
        }
      }
      await mutateYearMeta(curYear.year_id, (meta) => {
        meta.teacher_subjects.forEach((t) => { if (t.teacher_id === tid) { t.teacher_name = updatedInfo.name; t.teacher_username = updatedInfo.username; } });
        meta.class_teachers.forEach((ct) => { if (ct.teacher_id === tid) { ct.teacher_name = updatedInfo.name; ct.teacher_username = updatedInfo.username; } });
        return { patch: { teacher_subjects: meta.teacher_subjects, class_teachers: meta.class_teachers } };
      });
      return { ok: true, message: `Updated credentials for ${updatedInfo.name}.`, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, freshUDoc) };
    },

    async apiMarksheetAdminHandoverTeacher(auth, fromTeacherId, toTeacherId, opts) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'teachers');
      const curYear = resolveYear(settings, auth.year_id);
      const fromU = uDoc.mk_users.find((u) => u.id === String(fromTeacherId));
      const toU = uDoc.mk_users.find((u) => u.id === String(toTeacherId));
      if (!fromU || !toU) throw new Error('Select valid outgoing and incoming teachers.');
      if (fromU.id === toU.id) throw new Error('Outgoing and incoming teachers must be different.');
      const { result: counts } = await mutateYearMeta(curYear.year_id, (meta) => {
        let movedSubs = 0, movedCt = 0;
        meta.teacher_subjects.forEach((t) => {
          if (t.teacher_id === fromU.id) {
            t.teacher_id = toU.id; t.teacher_name = toU.teacher_name; t.teacher_username = toU.username;
            movedSubs++;
          }
        });
        meta.class_teachers.forEach((ct) => {
          if (ct.teacher_id === fromU.id) {
            ct.teacher_id = toU.id; ct.teacher_name = toU.teacher_name; ct.teacher_username = toU.username;
            movedCt++;
          }
        });
        return { patch: { teacher_subjects: meta.teacher_subjects, class_teachers: meta.class_teachers }, result: { movedSubs, movedCt } };
      });
      let outUDoc = uDoc;
      if (opts && opts.deactivate_old && fromU.role !== 'admin') {
        const txRes = await mutateUsersDoc((ud) => {
          const fu = ud.mk_users.find((u) => u.id === fromU.id);
          if (fu && fu.role !== 'admin') fu.status = 'Inactive';
          return { patch: { mk_users: ud.mk_users } };
        });
        outUDoc = txRes.uDoc;
      }
      return {
        ok: true,
        message: `Handover complete: ${counts.movedSubs} subject(s) & ${counts.movedCt} class teacher role(s) transferred to ${toU.teacher_name}.`,
        bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, outUDoc)
      };
    },

    async apiMarksheetAdminAssignRole(auth, payload) {
      const { user, settings, uDoc } = await requireMkAuth(auth, 'teachers');
      const curYear = resolveYear(settings, auth.year_id);
      const tid = String(payload && payload.teacher_id || '');
      const cid = String(payload && payload.class_id || '');
      const sid = String(payload && payload.subject_id || '');
      const roleType = String(payload && payload.role_type || 'subject').toLowerCase();
      const target = uDoc.mk_users.find((u) => u.id === tid);
      if (!target || !cid) throw new Error('Select Teacher and Class.');
      if (roleType !== 'class_teacher' && !sid) throw new Error('Select a Subject.');
      const { result: msg } = await mutateYearMeta(curYear.year_id, (meta) => {
        const cObj = meta.classes.find((c) => c.id === cid);
        const clsLabel = cObj ? `${cObj.class_name} - ${cObj.section_name}` : cid;
        if (roleType === 'class_teacher') {
          const idx = meta.class_teachers.findIndex((ct) => ct.class_id === cid);
          const rec = { class_id: cid, class_section: clsLabel, teacher_id: target.id, teacher_username: target.username, teacher_name: target.teacher_name, updated_at: nowIso() };
          if (idx !== -1) meta.class_teachers[idx] = rec; else meta.class_teachers.push(rec);
          return { patch: { class_teachers: meta.class_teachers }, result: `${target.teacher_name} assigned as Class Teacher of ${clsLabel}.` };
        }
        const sObj = meta.subjects.find((s) => s.id === sid);
        const sNameUpAdm = String((sObj && sObj.name) || sid).trim().toUpperCase();
        const isRdAdm = sNameUpAdm === 'ENG READING' || sNameUpAdm === 'TAM READING' || sNameUpAdm === 'HIN READING' || sNameUpAdm.includes('READING');
        const sameList = meta.teacher_subjects.filter((t) => t.class_id === cid && t.subject_id === sid);
        const alreadySame = meta.teacher_subjects.findIndex((t) => t.class_id === cid && t.subject_id === sid && t.teacher_id === target.id);
        if (alreadySame !== -1) {
          meta.teacher_subjects[alreadySame].teacher_name = target.teacher_name;
          meta.teacher_subjects[alreadySame].teacher_username = target.username;
        } else if (isRdAdm && sameList.length < 2) {
          meta.teacher_subjects.push({
            id: uid('TS'),
            teacher_id: target.id, teacher_username: target.username, teacher_name: target.teacher_name,
            class_id: cid, class_section: clsLabel, subject_id: sid, subject_name: sObj ? sObj.name : sid, created_at: nowIso()
          });
        } else {
          const idx = meta.teacher_subjects.findIndex((t) => t.class_id === cid && t.subject_id === sid);
          const rec = {
            id: idx !== -1 ? meta.teacher_subjects[idx].id : uid('TS'),
            teacher_id: target.id, teacher_username: target.username, teacher_name: target.teacher_name,
            class_id: cid, class_section: clsLabel, subject_id: sid, subject_name: sObj ? sObj.name : sid, created_at: nowIso()
          };
          if (idx !== -1) meta.teacher_subjects[idx] = rec; else meta.teacher_subjects.push(rec);
        }
        return { patch: { teacher_subjects: meta.teacher_subjects }, result: `${target.teacher_name} assigned to ${sObj ? sObj.name : sid} (${clsLabel}).` };
      });
      return { ok: true, message: msg, bootstrap: await buildMkBootstrap(user, curYear.year_id, settings, uDoc) };
    },

    async apiMarksheetGetMarks(auth, examId, classId, subjectId) {
      const { user, settings } = await requireMkAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const examObj = meta.exams.find((e) => e.id === String(examId || ''));
      const dlInfo = evaluateDeadlineLock(user, examObj, meta, classId, subjectId);
      const docId = `${curYear.year_id}_${examId}_${classId}_${subjectId}`;
      const snap = await getDb().collection('bku_marks').doc(docId).get();
      if (!snap.exists) {
        return {
          ok: true, already_saved: false, entered_by: '',
          has_saved_split: false, internal_max: 0, external_max: 0,
          components: null, pass_marks: null, convert_total_to: 0, grade_only: false, marks_map: {},
          ...dlInfo
        };
      }
      const d = snap.data() || {};
      return {
        ok: true, already_saved: true, entered_by: d.entered_by || '',
        has_saved_split: false, internal_max: 0, external_max: 0,
        components: d.components || null,
        pass_marks: d.pass_marks !== undefined ? d.pass_marks : null,
        convert_total_to: Number(d.convert_total_to) || 0,
        grade_only: Boolean(d.grade_only),
        marks_map: d.marks_map || {},
        ...dlInfo
      };
    },

    async apiMarksheetSaveMarks(auth, payload) {
      const { user, settings } = await requireMkAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const eid = String(payload.exam_id || '');
      const cid = String(payload.class_id || '');
      const sid = String(payload.subject_id || '');
      const records = payload.records || [];
      if (!eid || !cid || !sid || !records.length) throw new Error('Exam, Class, Subject, and Student marks are required.');

      const meta = await getYearMeta(curYear.year_id);
      const wCfg = meta.wing_config;
      if (wCfg && wCfg.filter_enabled && Array.isArray(wCfg.exam_rules)) {
        const exRules = wCfg.exam_rules.filter((r) => r.exam_id === eid && r.wing_id && Array.isArray(r.allowed_presets) && r.allowed_presets.length > 0);
        if (exRules.length > 0) {
          const clsWing = (wCfg.class_wings && wCfg.class_wings[cid]) ? wCfg.class_wings[cid] : '';
          const allowedSet = new Set(exRules.map((r) => r.wing_id));
          if (!clsWing || !allowedSet.has(clsWing)) {
            const allowedNames = Array.from(allowedSet).map((wid) => {
              const wo = Array.isArray(wCfg.wings) ? wCfg.wings.find((w) => w.id === wid) : null;
              return wo ? wo.name : wid;
            }).join(', ');
            throw new Error(`This exam is restricted to ${allowedNames} wing(s) only. Selected class does not belong to an allowed wing.`);
          }
        }
      }
      if (user.role !== 'admin') {
        const assignedList = meta.teacher_subjects.filter((t) => t.class_id === cid && t.subject_id === sid);
        if (assignedList.length && !assignedList.some((a) => a.teacher_id === user.id)) {
          throw new Error(`Marks for this subject can only be entered by ${assignedList.map((a) => a.teacher_name).join(' / ')} or Marksheet Admin.`);
        }
      }

      const examObj = meta.exams.find((e) => e.id === eid) || { max_marks: 100, pass_marks: 40 };
      const dlInfo = evaluateDeadlineLock(user, examObj, meta, cid, sid);
      if (dlInfo.deadline_locked) {
        throw new Error('Mark submission deadline has passed. Ask your Class Teacher (or Marksheet Admin if you are Class Teacher) to enable this subject.');
      }
      const comps = sanitizeComponents(payload.components, examObj.max_marks);
      let rawTotalMax = comps.reduce((acc, c) => acc + (c.mode === 'convert' ? c.convert_to : c.max), 0);
      rawTotalMax = Math.round(rawTotalMax * 100) / 100;
      const convertTotalTo = (Number(payload.convert_total_to) > 0) ? Math.round(Number(payload.convert_total_to) * 100) / 100 : 0;
      const effMax = convertTotalTo > 0 ? convertTotalTo : (rawTotalMax || examObj.max_marks);
      const rawPass = payload.pass_marks;
      const gradeOnly = Boolean(payload.grade_only);
      const isReadingOnly = Boolean(gradeOnly && comps.length === 1 && Number(comps[0].max) === 5 && String(comps[0].label || '').toUpperCase() === 'RD');
      const isDirectNoTotal = Boolean(gradeOnly && comps.length === 1 && String(comps[0].label || '').toUpperCase() === 'DR');
      let effPass = (rawPass !== undefined && rawPass !== null && String(rawPass).trim() !== '' && !isNaN(Number(rawPass)))
        ? Number(rawPass) : Math.round(effMax * 0.35);
      if (isReadingOnly) effPass = 0;
      if (effPass < 0 || effPass > effMax) throw new Error(`Pass Marks (${effPass}) cannot exceed TOT(${effMax}).`);
      const validGrades = ['O', 'E', 'A', 'B', 'C', 'D', 'F'];
      const marksMap = {};
      let savedCount = 0;
      for (const rec of records) {
        const cvIn = rec.comp_values || {};
        const cleanCv = {};
        for (const cd of comps) {
          const rawV = String((cvIn[cd.key] !== undefined && cvIn[cd.key] !== null) ? cvIn[cd.key] : '').trim().toUpperCase();
          if (rawV !== '' && rawV !== 'AB' && rawV !== 'NA') {
            if (gradeOnly && !isReadingOnly && !isDirectNoTotal && validGrades.includes(rawV)) {
              // Valid direct letter grade for Grade-Only subject
            } else {
              const numV = Number(rawV);
              if (isNaN(numV) || numV < 0 || numV > cd.max) {
                throw new Error(`Invalid "${cd.label}" marks "${rawV}" for ${rec.name}. Must be 0 to ${cd.max}, AB, or NA.`);
              }
            }
          }
          cleanCv[cd.key] = rawV;
        }
        const mVal = computeComponentTotal(comps, cleanCv, convertTotalTo);
        const grade = computeGrade(mVal, effMax, effPass);
        marksMap[String(rec.student_id)] = { comp_values: cleanCv, marks: mVal, grade };
        if (mVal !== '') savedCount++;
      }

      const docId = `${curYear.year_id}_${eid}_${cid}_${sid}`;
      await getDb().collection('bku_marks').doc(docId).set({
        year_id: curYear.year_id, exam_id: eid, class_id: cid, subject_id: sid,
        grade_only: gradeOnly,
        components: comps, total_max: effMax, pass_marks: effPass, convert_total_to: convertTotalTo,
        entered_by: user.teacher_name, updated_at: nowIso(), marks_map: marksMap
      });

      return { ok: true, saved: savedCount, total: records.length, total_max: effMax, pass_marks: effPass, convert_total_to: convertTotalTo, components: comps };
    },

    async apiMarksheetGetClassMarksheet(auth, examId, classId) {
      const { user, settings } = await requireMkAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const eid = String(examId || '').trim();
      const cid = String(classId || '').trim();
      if (!eid || !cid) throw new Error('Select Exam and Class / Section.');

      const meta = await getYearMeta(curYear.year_id);
      const ctRec = meta.class_teachers.find((ct) => ct.class_id === cid);
      const hasCustomClassSheet = Array.isArray(user.allowed_tabs) && user.allowed_tabs.includes('classsheet');
      if (user.role !== 'admin' && !hasCustomClassSheet && (!ctRec || ctRec.teacher_id !== user.id)) {
        throw new Error('Only the assigned Class Teacher (or Marksheet Admin) can view the full Class Marksheet.');
      }

      const examObj = meta.exams.find((e) => e.id === eid);
      if (!examObj) throw new Error('Selected Exam not found.');
      const cObj = meta.classes.find((c) => c.id === cid);
      const clsLabel = cObj ? `${cObj.class_name} - ${cObj.section_name}` : cid;

      // Resolve class subjects in Excel Grid order
      const allSubsSorted = (meta.subjects || []).slice().sort((a, b) => (a.sort_order || 0) - (b.sort_order || 0));
      const subMap = {};
      allSubsSorted.forEach((s) => { subMap[s.id] = s; });

      const exCs = (meta.class_subjects || []).filter((cs) => cs.class_id === cid && cs.exam_id === eid).sort((a, b) => (a.sort_order || 0) - (b.sort_order || 0));
      const defCs = (meta.class_subjects || []).filter((cs) => cs.class_id === cid && (!cs.exam_id || cs.exam_id === 'ALL')).sort((a, b) => (a.sort_order || 0) - (b.sort_order || 0));
      const activeCs = exCs.length ? exCs : defCs;
      const chosenSubIds = activeCs.length ? activeCs.map((x) => x.subject_id) : allSubsSorted.map((s) => s.id);

      // Load all mark docs for this year + exam + class
      const marksSnap = await getDb().collection('bku_marks')
        .where('year_id', '==', curYear.year_id)
        .where('exam_id', '==', eid)
        .where('class_id', '==', cid)
        .get();
      const docBySub = {};
      marksSnap.forEach((doc) => {
        const d = doc.data() || {};
        docBySub[d.subject_id] = d;
      });

      const finalSubIds = chosenSubIds.slice();
      Object.keys(docBySub).forEach((sid) => { if (!finalSubIds.includes(sid)) finalSubIds.push(sid); });

      const subjects = finalSubIds.map((sid) => {
        const mDoc = docBySub[sid] || null;
        const totMax = mDoc ? (Number(mDoc.total_max) || examObj.max_marks) : examObj.max_marks;
        const passMarks = (mDoc && mDoc.pass_marks !== undefined && mDoc.pass_marks !== null) ? Number(mDoc.pass_marks) : Math.round(totMax * 0.35);
        const subNameStr = (subMap[sid] && subMap[sid].name) || sid;
        const subNameUp = String(subNameStr).trim().toUpperCase();
        const isReadingByName = subNameUp === 'ENG READING' || subNameUp === 'TAM READING' || subNameUp === 'HIN READING' || subNameUp.includes('READING');
        const rawComps = (mDoc && Array.isArray(mDoc.components)) ? mDoc.components : [];
        const gradeOnly = Boolean(mDoc && mDoc.grade_only);
        const isReadingOnly = Boolean(isReadingByName || (gradeOnly && rawComps.length === 1 && Number(rawComps[0].max) === 5 && String(rawComps[0].label || '').toUpperCase() === 'RD'));
        const isDirectNoTotal = Boolean(gradeOnly && rawComps.length === 1 && String(rawComps[0].label || '').toUpperCase() === 'DR');
        const effGradeOnly = Boolean(gradeOnly || isReadingOnly || isDirectNoTotal);
        const visComps = rawComps.filter((c) => c.show_in_class_sheet !== false);
        const showDetailCols = !effGradeOnly && visComps.length > 0 && ((visComps.length > 1) || (visComps.length === 1 && (visComps[0].mode === 'convert' || rawComps.length > 1)));
        return {
          id: sid,
          name: subNameStr,
          total_max: totMax,
          pass_marks: passMarks,
          grade_only: effGradeOnly,
          is_reading_only: isReadingOnly,
          is_direct_no_total: isDirectNoTotal,
          components: showDetailCols ? visComps : []
        };
      });

      // V92: Apply Merged Elective Subject Rules (e.g., VI-SUBJECT = Comp + PE)
      const mergedRules = (meta.merged_subjects || []).filter((r) => {
        if (!r || !r.label || !Array.isArray(r.source_subject_ids) || r.source_subject_ids.length < 1) return false;
        if (Array.isArray(r.class_ids) && r.class_ids.length > 0 && !r.class_ids.includes(cid)) return false;
        return true;
      });
      const hiddenSubIds = new Set();
      const mergedByFirstId = {};
      mergedRules.forEach((rule) => {
        const matched = subjects.filter((s) => rule.source_subject_ids.includes(s.id) && !hiddenSubIds.has(s.id));
        if (matched.length < 2) return; // V92 fix: only merge when 2+ source subjects exist in class
        const first = matched[0];
        const mId = `merged_${rule.id || String(rule.label).replace(/[^a-zA-Z0-9_]/g, '_')}`;
        mergedByFirstId[first.id] = {
          id: mId,
          name: String(rule.label).trim(),
          total_max: first.total_max,
          pass_marks: first.pass_marks,
          grade_only: false,
          is_reading_only: false,
          is_direct_no_total: false,
          is_merged: true,
          merged_source_ids: matched.map((m) => m.id),
          merged_source_names: matched.map((m) => m.name),
          components: []
        };
        matched.slice(1).forEach((m) => hiddenSubIds.add(m.id));
      });
      const displaySubjects = [];
      subjects.forEach((s) => {
        if (hiddenSubIds.has(s.id)) return;
        if (mergedByFirstId[s.id]) displaySubjects.push(mergedByFirstId[s.id]);
        else displaySubjects.push(s);
      });

      const studentGroupsMap = (meta.student_groups && typeof meta.student_groups === 'object') ? meta.student_groups : {};
      const clsStudents = (await getClassStudentsDoc(curYear.year_id, cid))
        .slice()
        .sort((a, b) => String(a.roll_no).localeCompare(String(b.roll_no), undefined, { numeric: true }));

      // V34: Load Class Teacher entered Exam Attendance (e.g. "85/90")
      const exAttDocId = `${curYear.year_id}_${eid}_${cid}`;
      const exAttSnap = await getDb().collection('bku_exam_attendance').doc(exAttDocId).get();
      const exAttMap = exAttSnap.exists ? ((exAttSnap.data() || {}).attendance_map || {}) : {};

      const rowsOut = clsStudents.map((st) => {
        const subjectMarks = {};
        let totObt = 0, totMax = 0, anyEnt = false, anyFail = false;
        displaySubjects.forEach((s) => {
          let cell = { comp_values: null, marks: '', grade: '' };
          let mv = '';
          let mvGrade = '';
          let mergedSource = '';
          if (s.is_merged && Array.isArray(s.merged_source_ids)) {
            let bestNum = null;
            let hasAb = false;
            let hasNa = false;
            s.merged_source_ids.forEach((srcId, idx) => {
              const srcDoc = docBySub[srcId];
              const srcCell = (srcDoc && srcDoc.marks_map && srcDoc.marks_map[st.id]) || null;
              if (!srcCell) return;
              const rawV = String(srcCell.marks !== undefined && srcCell.marks !== null ? srcCell.marks : '').trim();
              if (rawV === '') return;
              const rawUp = rawV.toUpperCase();
              const srcName = (s.merged_source_names && s.merged_source_names[idx]) || srcId;
              if (rawUp === 'NA') { hasNa = true; return; }
              if (rawUp === 'AB') { hasAb = true; if (!mergedSource) mergedSource = srcName; return; }
              const n = Number(rawV);
              if (!isNaN(n)) {
                const rn = Math.round(Number((n + 1e-9).toFixed(6)));
                if (bestNum === null || rn > bestNum) {
                  bestNum = rn;
                  mergedSource = srcName;
                }
              }
            });
            if (bestNum !== null) {
              mv = String(bestNum);
              mvGrade = computeGrade(mv, s.total_max, s.pass_marks);
            } else if (hasAb) {
              mv = 'AB';
              mvGrade = 'F';
            } else if (hasNa) {
              mv = 'NA';
              mvGrade = '';
            }
          } else {
            const mDoc = docBySub[s.id];
            cell = (mDoc && mDoc.marks_map && mDoc.marks_map[st.id]) || { comp_values: null, marks: '', grade: '' };
            mv = String(cell.marks !== undefined && cell.marks !== null ? cell.marks : '').trim();
            mvGrade = cell.grade || '';
            if (mv !== '' && !['AB', 'NA', 'O', 'E', 'A', 'B', 'C', 'D', 'F'].includes(mv.toUpperCase()) && !isNaN(Number(mv))) {
              const roundedMv = Math.round(Number((Number(mv) + 1e-9).toFixed(6)));
              mv = String(roundedMv);
              mvGrade = computeGrade(mv, s.total_max, s.pass_marks);
            }
          }
          subjectMarks[s.id] = { comp_values: cell.comp_values || null, marks: mv, grade: mvGrade, merged_source: mergedSource };
          if (s.grade_only || s.is_reading_only || s.is_direct_no_total) return; // Grade-only & Reading subjects excluded from Grand Total
          const mvUp = mv.toUpperCase();
          if (mvUp === '' || mvUp === 'NA') return; // Optional/unassigned language excluded from student's Grand Total
          totMax += s.total_max;
          anyEnt = true;
          if (mvUp === 'AB') {
            anyFail = true;
          } else {
            const num = Number(mv);
            if (!isNaN(num)) {
              totObt += num;
              if (num < s.pass_marks) anyFail = true;
            }
          }
        });
        const pct = (anyEnt && totMax > 0) ? Math.round((totObt / totMax) * 1000) / 10 : '';
        if (pct !== '' && Number(pct) < 40) anyFail = true;
        const overallGrade = anyEnt ? (anyFail ? 'F' : computeGrade(pct, 100, 40)) : '';
        const grp = String(studentGroupsMap[st.id] || 'Main').trim() || 'Main';
        return {
          id: st.id, roll_no: st.roll_no, name: st.name,
          group: grp,
          subject_marks: subjectMarks,
          total_obtained: anyEnt ? Math.round(Number((totObt + 1e-9).toFixed(6))) : '',
          total_max: totMax,
          percentage: pct,
          overall_grade: overallGrade,
          exam_attendance: String(exAttMap[st.id] || '').trim(),
          result: !anyEnt ? 'PENDING' : (anyFail ? 'FAIL' : 'PASS'),
          rank: '-'
        };
      });

      // V92: Group ordering — Main / Science on top, then Commerce / Computer / Humanities at bottom
      rowsOut.sort((a, b) => {
        const ga = (a.group || 'Main').toLowerCase() === 'main' ? '' : (a.group || '').toLowerCase();
        const gb = (b.group || 'Main').toLowerCase() === 'main' ? '' : (b.group || '').toLowerCase();
        if (ga !== gb) return ga.localeCompare(gb);
        return String(a.roll_no).localeCompare(String(b.roll_no), undefined, { numeric: true });
      });
      const groupCounts = {};
      rowsOut.forEach((r) => {
        const g = r.group || 'Main';
        groupCounts[g] = (groupCounts[g] || 0) + 1;
      });

      // V94: Group-wise Ranking (e.g. Science /1000 ranked separately from Commerce /800)
      const hasMultiGroup = Object.keys(groupCounts).some((k) => k.toLowerCase() !== 'main');
      if (hasMultiGroup) {
        const distinctGroups = Object.keys(groupCounts);
        distinctGroups.forEach((grpName) => {
          const gRanked = rowsOut
            .filter((r) => (r.group || 'Main') === grpName && r.result === 'PASS' && r.total_obtained !== '')
            .sort((a, b) => Number(b.percentage) - Number(a.percentage) || Number(b.total_obtained) - Number(a.total_obtained));
          let gRank = 0, gLast = null;
          gRanked.forEach((r, idx) => {
            const scoreKey = Number(r.percentage);
            if (gLast === null || scoreKey < gLast) { gRank = idx + 1; gLast = scoreKey; }
            r.rank = gRank;
          });
        });
      } else {
        const ranked = rowsOut.filter((r) => r.result === 'PASS' && r.total_obtained !== '').sort((a, b) => Number(b.total_obtained) - Number(a.total_obtained));
        let curRank = 0, lastScore = null;
        ranked.forEach((r, idx) => {
          if (lastScore === null || Number(r.total_obtained) < lastScore) { curRank = idx + 1; lastScore = Number(r.total_obtained); }
          r.rank = curRank;
        });
      }

      let passed = 0, failed = 0, pctSum = 0, pctCnt = 0;
      const groupSummary = {};
      rowsOut.forEach((r) => {
        if (r.result === 'PASS') passed++; else if (r.result === 'FAIL') failed++;
        if (r.percentage !== '') { pctSum += Number(r.percentage); pctCnt++; }
        const g = r.group || 'Main';
        if (!groupSummary[g]) groupSummary[g] = { count: 0, passed: 0, failed: 0, pctSum: 0, pctCnt: 0, max_total: 0 };
        groupSummary[g].count++;
        if (r.result === 'PASS') groupSummary[g].passed++;
        else if (r.result === 'FAIL') groupSummary[g].failed++;
        if (r.percentage !== '') { groupSummary[g].pctSum += Number(r.percentage); groupSummary[g].pctCnt++; }
        if (Number(r.total_max) > groupSummary[g].max_total) groupSummary[g].max_total = Number(r.total_max);
      });
      Object.keys(groupSummary).forEach((g) => {
        const gs = groupSummary[g];
        gs.avg_percentage = gs.pctCnt ? Math.round((gs.pctSum / gs.pctCnt) * 10) / 10 : 0;
        delete gs.pctSum;
        delete gs.pctCnt;
      });

      return {
        ok: true,
        academic_year: curYear.year_label,
        exam: examObj,
        class_id: cid,
        class_section: clsLabel,
        class_teacher_name: ctRec ? ctRec.teacher_name : 'Not Assigned',
        subjects: displaySubjects,
        group_counts: groupCounts,
        group_summary: groupSummary,
        has_groups: hasMultiGroup,
        students: rowsOut,
        summary: {
          total_students: rowsOut.length, passed, failed,
          avg_percentage: pctCnt > 0 ? Math.round((pctSum / pctCnt) * 10) / 10 : 0
        }
      };
    },

    // ===== V31 BONUS: 1-CLICK GOOGLE SHEET (.xlsx) MIGRATION IMPORTER =====
    async apiMarksheetSaveClassAttendance(auth, examId, classId, attendanceMap) {
      const { user, settings } = await requireMkAuth(auth);
      const curYear = resolveYear(settings, auth.year_id);
      const eid = String(examId || '').trim();
      const cid = String(classId || '').trim();
      if (!eid || !cid) throw new Error('Select Exam and Class / Section.');
      const meta = await getYearMeta(curYear.year_id);
      const ctRec = meta.class_teachers.find((ct) => ct.class_id === cid);
      const hasCustomClassSheet = Array.isArray(user.allowed_tabs) && user.allowed_tabs.includes('classsheet');
      if (user.role !== 'admin' && !hasCustomClassSheet && (!ctRec || ctRec.teacher_id !== user.id)) {
        throw new Error('Only the assigned Class Teacher (or Marksheet Admin) can save Class Attendance.');
      }
      const cleanMap = {};
      if (attendanceMap && typeof attendanceMap === 'object') {
        Object.keys(attendanceMap).forEach((sid) => {
          const v = String(attendanceMap[sid] === null || attendanceMap[sid] === undefined ? '' : attendanceMap[sid]).trim().slice(0, 20);
          if (v !== '') cleanMap[String(sid)] = v;
        });
      }
      const docId = `${curYear.year_id}_${eid}_${cid}`;
      await getDb().collection('bku_exam_attendance').doc(docId).set({
        year_id: curYear.year_id,
        exam_id: eid,
        class_id: cid,
        updated_by: user.teacher_name,
        updated_at: nowIso(),
        attendance_map: cleanMap
      });
      return { ok: true, saved_count: Object.keys(cleanMap).length };
    },

    async apiFirebaseImportExcel(auth, workbookData) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const curYear = resolveYear(settings, auth.year_id);
      const meta = await getYearMeta(curYear.year_id);
      const uDoc = await getUsersDoc();
      const wb = workbookData || {};
      const summary = {
        users: 0,
        classes: 0,
        students: 0,
        attendance_days: 0,
        attendance_rows: 0,
        mk_users: 0,
        subjects: 0,
        exams: 0,
        class_subjects: 0,
        teacher_subjects: 0,
        class_teachers: 0,
        schemes: 0,
        marks_rows: 0
      };

      const commitBatches = async (ops) => {
        const CHUNK = 350;
        for (let i = 0; i < ops.length; i += CHUNK) {
          const batch = getDb().batch();
          const slice = ops.slice(i, i + CHUNK);
          for (const op of slice) {
            if (op.merge) batch.set(op.ref, op.data, { merge: true });
            else batch.set(op.ref, op.data);
          }
          await batch.commit();
        }
      };

      const parseIdList = (val) => {
        const s = String(val === null || val === undefined ? '' : val).trim();
        if (!s || s.toUpperCase() === 'ALL') return [];
        if (s.startsWith('[')) {
          try {
            const arr = JSON.parse(s);
            if (Array.isArray(arr)) return arr.map((x) => String(x || '').trim()).filter(Boolean);
          } catch (e) {}
        }
        return s.split(',').map((x) => x.trim()).filter((x) => x && x.toUpperCase() !== 'ALL');
      };

      // 1. Attendance Users sheet
      let usersChanged = false;
      if (Array.isArray(wb.Users) && wb.Users.length) {
        wb.Users.forEach((r) => {
          const uname = String(r.Username || r.username || '').trim();
          if (!uname) return;
          const idx = (uDoc.att_users || []).findIndex((u) => String(u.username || '').toLowerCase() === uname.toLowerCase());
          const existing = idx >= 0 ? uDoc.att_users[idx] : null;
          const rawPwd = String(r.Password !== undefined ? r.Password : (r.password !== undefined ? r.password : '')).trim();
          const pwd = rawPwd || (existing ? String(existing.password || '') : '');
          if (!pwd) return;
          const role = String(r.Role || r.role || (existing && existing.role) || 'teacher').trim().toLowerCase() === 'admin' ? 'admin' : 'teacher';
          const dname = String(r.DisplayName || r['Display Name'] || (existing && existing.display_name) || uname).trim();
          if (idx >= 0) {
            uDoc.att_users[idx] = { username: uname, password: pwd, role, display_name: dname };
          } else {
            uDoc.att_users.push({ username: uname, password: pwd, role, display_name: dname });
          }
          summary.users++;
          usersChanged = true;
        });
      }

      // 2. Classes sheet (V100: also record classIdAlias for cross-DB Excel imports)
      const classIdAlias = {};
      if (Array.isArray(wb.Classes) && wb.Classes.length) {
        const byKey = new Map();
        const byId = new Map();
        (meta.classes || []).forEach((c, idx) => {
          byKey.set(`${String(c.class_name).toLowerCase()}|${String(c.section_name).toLowerCase()}`, idx);
          byId.set(String(c.id), idx);
        });
        wb.Classes.forEach((r) => {
          const cid = String(r.ID || r.ClassID || '').trim() || uid('CLS');
          const cn = String(r.ClassName || r['Class Name'] || '').trim();
          const sn = String(r.SectionName || r['Section Name'] || r.Section || '').trim();
          if (!cn || !sn) return;
          const k = `${cn.toLowerCase()}|${sn.toLowerCase()}`;
          const rec = { id: cid, class_name: cn, section_name: sn, created_at: String(r.CreatedAt || nowIso()) };
          if (byId.has(cid)) {
            meta.classes[byId.get(cid)] = rec;
          } else if (byKey.has(k)) {
            const idx = byKey.get(k);
            const existing = meta.classes[idx];
            meta.classes[idx] = { ...existing, class_name: cn, section_name: sn };
            classIdAlias[cid] = existing.id;
            byId.set(existing.id, idx);
            byId.set(cid, idx);
          } else {
            const idx = meta.classes.length;
            meta.classes.push(rec);
            byId.set(cid, idx);
            byKey.set(k, idx);
          }
          summary.classes++;
        });
      }

      const clsMap = {};
      const clsNameToId = {};
      (meta.classes || []).forEach((c) => {
        clsMap[c.id] = `${c.class_name} - ${c.section_name}`;
        clsNameToId[`${c.class_name.toLowerCase()}|${c.section_name.toLowerCase()}`] = c.id;
        clsNameToId[`${c.class_name} - ${c.section_name}`.toLowerCase()] = c.id;
      });

      // 3. Students sheet
      if (Array.isArray(wb.Students) && wb.Students.length) {
        const byClass = {};
        wb.Students.forEach((r) => {
          const roll = String(r.RollNo || r['Roll No'] || '').trim();
          const name = String(r.StudentName || r.Name || r['Student Name'] || '').trim();
          if (!roll || !name) return;
          let targetCid = String(r.ClassID || '').trim();
          if (!targetCid || !clsMap[targetCid]) {
            const cn = String(r.ClassName || r['Class Name'] || '').trim();
            const sn = String(r.SectionName || r['Section Name'] || r.Section || '').trim();
            if (cn && sn && clsNameToId[`${cn.toLowerCase()}|${sn.toLowerCase()}`]) {
              targetCid = clsNameToId[`${cn.toLowerCase()}|${sn.toLowerCase()}`];
            } else if (cn && sn && !targetCid) {
              targetCid = uid('CLS');
              meta.classes.push({ id: targetCid, class_name: cn, section_name: sn, created_at: nowIso() });
              clsMap[targetCid] = `${cn} - ${sn}`;
              clsNameToId[`${cn.toLowerCase()}|${sn.toLowerCase()}`] = targetCid;
              summary.classes++;
            }
          }
          if (!targetCid) return;
          if (!byClass[targetCid]) byClass[targetCid] = [];
          byClass[targetCid].push({
            id: String(r.ID || r.StudentID || uid('STU')).trim(),
            roll_no: roll,
            name,
            class_id: targetCid,
            parent_phone: String(r.ParentPhone || r['Parent Phone'] || '').trim(),
            gender: normalizeGender(r.Gender)
          });
        });
        for (const cid of Object.keys(byClass)) {
          const cur = await getClassStudentsDoc(curYear.year_id, cid);
          const mapById = new Map();
          cur.forEach((x) => mapById.set(String(x.id), x));
          byClass[cid].forEach((x) => {
            mapById.set(String(x.id), x);
            summary.students++;
          });
          await saveClassStudentsDoc(curYear.year_id, cid, Array.from(mapById.values()));
        }
      }

      // 4. Attendance sheet (Old Daily Attendance Records)
      if (Array.isArray(wb.Attendance) && wb.Attendance.length) {
        const grouped = {};
        wb.Attendance.forEach((r) => {
          const rawDate = r.Date || r.date || '';
          const dStr = normalizeDateStr(rawDate);
          if (!dStr) return;
          let cid = String(r.ClassID || '').trim();
          const cSec = String(r.ClassSection || '').trim();
          if ((!cid || !clsMap[cid]) && cSec && clsNameToId[cSec.toLowerCase()]) {
            cid = clsNameToId[cSec.toLowerCase()];
          }
          const sid = String(r.StudentID || '').trim();
          const statusRaw = String(r.Status || '').trim().toLowerCase();
          if (!cid || !sid || !statusRaw) return;
          const status = statusRaw === 'absent' || statusRaw === 'a' ? 'Absent' : 'Present';
          const key = `${dStr}||${cid}`;
          if (!grouped[key]) {
            grouped[key] = {
              year_id: String(curYear.year_id),
              date: dStr,
              class_id: cid,
              class_section: cSec || clsMap[cid] || cid,
              marked_by: String(r.MarkedBy || '').trim(),
              updated_at: String(r.UpdatedAt || nowIso()),
              records: {}
            };
          }
          grouped[key].records[sid] = status;
          if (!grouped[key].marked_by && r.MarkedBy) grouped[key].marked_by = String(r.MarkedBy).trim();
          summary.attendance_rows++;
        });
        const attOps = [];
        for (const key of Object.keys(grouped)) {
          const docData = grouped[key];
          const docId = `${curYear.year_id}_${docData.date}_${docData.class_id}`;
          attOps.push({
            ref: getDb().collection('bku_attendance').doc(docId),
            data: docData,
            merge: true
          });
          summary.attendance_days++;
        }
        if (attOps.length) await commitBatches(attOps);
      }

      // 5. Marksheet_Users sheet (V99 fix: preserve role_label, allowed_tabs, existing password if blank, and recovery_pin!)
      if (Array.isArray(wb.Marksheet_Users) && wb.Marksheet_Users.length) {
        wb.Marksheet_Users.forEach((r) => {
          const uname = String(r.Username || '').trim();
          if (!uname) return;
          const idx = (uDoc.mk_users || []).findIndex((u) => String(u.username || '').toLowerCase() === uname.toLowerCase());
          const existing = idx >= 0 ? uDoc.mk_users[idx] : null;
          const rawPwd = String(r.Password !== undefined && r.Password !== null ? r.Password : '').trim();
          const finalPwd = rawPwd || (existing ? String(existing.password || '') : '1234');
          const rawTabsStr = r.AllowedTabs !== undefined ? String(r.AllowedTabs || '').trim() : undefined;
          const parsedTabs = rawTabsStr !== undefined
            ? (rawTabsStr ? rawTabsStr.split(',').map((t) => t.trim()).filter(Boolean) : null)
            : (existing && Array.isArray(existing.allowed_tabs) ? existing.allowed_tabs : null);
          const rec = {
            ...(existing || {}),
            id: String(r.ID || (existing && existing.id) || uid('MKU')).trim(),
            teacher_name: String(r.TeacherName || (existing && existing.teacher_name) || uname).trim(),
            email: String(r.Email !== undefined && r.Email !== '' ? r.Email : ((existing && existing.email) || '')).trim().toLowerCase(),
            phone: String(r.Phone !== undefined && r.Phone !== '' ? r.Phone : ((existing && existing.phone) || '')).trim(),
            username: uname,
            password: finalPwd,
            role: String(r.Role || (existing && existing.role) || 'teacher').trim().toLowerCase() === 'admin' ? 'admin' : 'teacher',
            role_label: r.RoleLabel !== undefined ? String(r.RoleLabel || '').trim() : ((existing && existing.role_label) || ''),
            allowed_tabs: (parsedTabs && parsedTabs.length) ? parsedTabs : null,
            status: String(r.Status || (existing && existing.status) || 'Active').trim() || 'Active',
            created_at: String(r.CreatedAt || (existing && existing.created_at) || nowIso())
          };
          if (idx >= 0) uDoc.mk_users[idx] = rec;
          else uDoc.mk_users.push(rec);
          summary.mk_users++;
          usersChanged = true;
        });
      }
      if (usersChanged) {
        await saveUsersDoc({ att_users: uDoc.att_users, mk_users: uDoc.mk_users });
      }

      // 6. Subjects sheet
      if (Array.isArray(wb.Subjects) && wb.Subjects.length) {
        const byId = new Map();
        const byName = new Map();
        (meta.subjects || []).forEach((s, idx) => {
          byId.set(String(s.id), idx);
          byName.set(String(s.name).toLowerCase(), idx);
        });
        let ord = meta.subjects.length;
        wb.Subjects.forEach((r) => {
          const name = String(r.SubjectName || r.Name || '').trim();
          if (!name) return;
          const sid = String(r.ID || '').trim() || uid('SUB');
          ord++;
          const rec = {
            id: sid,
            name,
            sort_order: Number(r.SortOrder) || ord,
            created_at: String(r.CreatedAt || nowIso())
          };
          if (byId.has(sid)) {
            meta.subjects[byId.get(sid)] = rec;
          } else if (byName.has(name.toLowerCase())) {
            const idx = byName.get(name.toLowerCase());
            meta.subjects[idx] = rec;
            byId.set(sid, idx);
          } else {
            const idx = meta.subjects.length;
            meta.subjects.push(rec);
            byId.set(sid, idx);
            byName.set(name.toLowerCase(), idx);
          }
          summary.subjects++;
        });
      }

      const subMap = {};
      (meta.subjects || []).forEach((s) => { subMap[s.id] = s.name; });

      // 7. Exams sheet
      if (Array.isArray(wb.Exams) && wb.Exams.length) {
        const byId = new Map();
        const byName = new Map();
        (meta.exams || []).forEach((e, idx) => {
          byId.set(String(e.id), idx);
          byName.set(String(e.name).toLowerCase(), idx);
        });
        wb.Exams.forEach((r) => {
          const name = String(r.ExamName || r.Name || '').trim();
          if (!name) return;
          const eid = String(r.ID || '').trim() || uid('EXM');
          const parsedPass = (r.PassMarks !== '' && r.PassMarks !== undefined && r.PassMarks !== null && !isNaN(Number(r.PassMarks))) ? Number(r.PassMarks) : 35;
          let cleanDl = '';
          const rawDl = String(r.DeadlineAt || r.deadline_at || '').trim();
          if (rawDl) {
            const dt = new Date(rawDl);
            if (!isNaN(dt.getTime())) cleanDl = dt.toISOString();
          }
          const rec = {
            id: eid,
            name,
            max_marks: Number(r.MaxMarks) || 100,
            pass_marks: parsedPass,
            deadline_at: cleanDl,
            class_ids: parseIdList(r.ClassIDs).map((c) => classIdAlias[c] || c),
            subject_ids: parseIdList(r.SubjectIDs),
            created_at: String(r.CreatedAt || nowIso())
          };
          if (byId.has(eid)) {
            meta.exams[byId.get(eid)] = rec;
          } else if (byName.has(name.toLowerCase())) {
            const idx = byName.get(name.toLowerCase());
            meta.exams[idx] = rec;
            byId.set(eid, idx);
          } else {
            const idx = meta.exams.length;
            meta.exams.push(rec);
            byId.set(eid, idx);
            byName.set(name.toLowerCase(), idx);
          }
          summary.exams++;
        });
      }

      // 8. ClassSubjects sheet
      if (Array.isArray(wb.ClassSubjects) && wb.ClassSubjects.length) {
        const byKey = new Map();
        (meta.class_subjects || []).forEach((cs, idx) => {
          byKey.set(`${cs.class_id}||${cs.subject_id}||${cs.exam_id || 'ALL'}`, idx);
        });
        wb.ClassSubjects.forEach((r, i) => {
          const rawCid = String(r.ClassID || '').trim();
          const cid = classIdAlias[rawCid] || rawCid;
          const sid = String(r.SubjectID || '').trim();
          if (!cid || !sid) return;
          const eid = String(r.ExamID || 'ALL').trim() || 'ALL';
          const k = `${cid}||${sid}||${eid}`;
          const rec = {
            id: String(r.ID || uid('CS')).trim(),
            class_id: cid,
            class_section: String(r.ClassSection || clsMap[cid] || cid).trim(),
            subject_id: sid,
            subject_name: String(r.SubjectName || subMap[sid] || sid).trim(),
            exam_id: eid,
            sort_order: Number(r.SortOrder) || (i + 1),
            created_at: String(r.CreatedAt || nowIso())
          };
          if (byKey.has(k)) {
            meta.class_subjects[byKey.get(k)] = rec;
          } else {
            byKey.set(k, meta.class_subjects.length);
            meta.class_subjects.push(rec);
          }
          summary.class_subjects++;
        });
      }

      // 9. TeacherSubjects sheet (V99 fix: include teacher_id in key so 2 Reading teachers are preserved!)
      if (Array.isArray(wb.TeacherSubjects) && wb.TeacherSubjects.length) {
        const byKey = new Map();
        (meta.teacher_subjects || []).forEach((ts, idx) => {
          byKey.set(`${ts.class_id}||${ts.subject_id}||${ts.teacher_id}`, idx);
        });
        wb.TeacherSubjects.forEach((r) => {
          const rawCid = String(r.ClassID || '').trim();
          const cid = classIdAlias[rawCid] || rawCid;
          const sid = String(r.SubjectID || '').trim();
          const tid = String(r.TeacherID || '').trim();
          if (!cid || !sid || !tid) return;
          const k = `${cid}||${sid}||${tid}`;
          const rec = {
            id: String(r.ID || uid('TS')).trim(),
            teacher_id: tid,
            teacher_username: String(r.TeacherUsername || '').trim(),
            teacher_name: String(r.TeacherName || '').trim(),
            class_id: cid,
            class_section: String(r.ClassSection || clsMap[cid] || cid).trim(),
            subject_id: sid,
            subject_name: String(r.SubjectName || subMap[sid] || sid).trim(),
            created_at: String(r.CreatedAt || nowIso())
          };
          if (byKey.has(k)) {
            meta.teacher_subjects[byKey.get(k)] = rec;
          } else {
            byKey.set(k, meta.teacher_subjects.length);
            meta.teacher_subjects.push(rec);
          }
          summary.teacher_subjects++;
        });
      }

      // 10. ClassTeachers sheet
      if (Array.isArray(wb.ClassTeachers) && wb.ClassTeachers.length) {
        const byCid = new Map();
        (meta.class_teachers || []).forEach((ct, idx) => {
          byCid.set(String(ct.class_id), idx);
        });
        wb.ClassTeachers.forEach((r) => {
          const rawCid = String(r.ClassID || '').trim();
          const cid = classIdAlias[rawCid] || rawCid;
          const tid = String(r.TeacherID || '').trim();
          if (!cid || !tid) return;
          const rec = {
            class_id: cid,
            class_section: String(r.ClassSection || clsMap[cid] || cid).trim(),
            teacher_id: tid,
            teacher_username: String(r.TeacherUsername || '').trim(),
            teacher_name: String(r.TeacherName || '').trim(),
            updated_at: String(r.UpdatedAt || nowIso())
          };
          if (byCid.has(cid)) {
            meta.class_teachers[byCid.get(cid)] = rec;
          } else {
            byCid.set(cid, meta.class_teachers.length);
            meta.class_teachers.push(rec);
          }
          summary.class_teachers++;
        });
      }

      await saveYearMeta(curYear.year_id, meta);

      // 11 & 12. SubjectSchemes + Marks sheets -> bku_marks/{yearId}_{eid}_{cid}_{sid}
      const examMap = {};
      (meta.exams || []).forEach((e) => { examMap[e.id] = e; });

      const marksBuckets = {};
      const ensureBucket = (eid, cid, sid) => {
        const bk = `${eid}||${cid}||${sid}`;
        if (!marksBuckets[bk]) {
          const ex = examMap[eid] || { max_marks: 100, pass_marks: 40 };
          marksBuckets[bk] = {
            year_id: String(curYear.year_id),
            exam_id: eid,
            class_id: cid,
            subject_id: sid,
            components: sanitizeComponents(null, ex.max_marks),
            total_max: Number(ex.max_marks) || 100,
            pass_marks: (ex.pass_marks !== '' && ex.pass_marks !== undefined && ex.pass_marks !== null && !isNaN(Number(ex.pass_marks))) ? Number(ex.pass_marks) : 35,
            convert_total_to: 0,
            grade_only: false,
            entered_by: 'Excel Import',
            updated_at: nowIso(),
            marks_map: {}
          };
        }
        return marksBuckets[bk];
      };

      if (Array.isArray(wb.SubjectSchemes) && wb.SubjectSchemes.length) {
        wb.SubjectSchemes.forEach((r) => {
          const eid = String(r.ExamID || '').trim();
          const rawCid = String(r.ClassID || '').trim();
          const cid = classIdAlias[rawCid] || rawCid;
          const sid = String(r.SubjectID || '').trim();
          if (!eid || !cid || !sid) return;
          const b = ensureBucket(eid, cid, sid);
          const rawJson = String(r.ComponentsJSON || '').trim();
          if (rawJson) {
            try {
              const parsed = JSON.parse(rawJson);
              if (Array.isArray(parsed)) {
                b.components = sanitizeComponents(parsed, Number(r.TotalMax) || b.total_max);
              } else if (parsed && typeof parsed === 'object') {
                if (Array.isArray(parsed.components)) {
                  b.components = sanitizeComponents(parsed.components, Number(r.TotalMax) || b.total_max);
                }
                if (Number(parsed.convert_total_to) > 0) {
                  b.convert_total_to = Number(parsed.convert_total_to);
                }
                if (parsed.grade_only !== undefined) {
                  b.grade_only = Boolean(parsed.grade_only);
                }
              }
            } catch (e) {}
          }
          if (r.GradeOnly !== undefined && String(r.GradeOnly).trim() !== '') {
            b.grade_only = String(r.GradeOnly).trim().toUpperCase() === 'TRUE';
          }
          if (Number(r.TotalMax) > 0) b.total_max = Number(r.TotalMax);
          if (Number(r.ConvertTotalTo) > 0 && !b.convert_total_to) b.convert_total_to = Number(r.ConvertTotalTo);
          if (r.PassMarks !== '' && r.PassMarks !== undefined && r.PassMarks !== null && !isNaN(Number(r.PassMarks))) {
            b.pass_marks = Number(r.PassMarks);
          }
          if (r.UpdatedBy) b.entered_by = String(r.UpdatedBy).trim();
          if (r.UpdatedAt) b.updated_at = String(r.UpdatedAt);
          summary.schemes++;
        });
      }

      if (Array.isArray(wb.Marks) && wb.Marks.length) {
        wb.Marks.forEach((r) => {
          const eid = String(r.ExamID || '').trim();
          const rawCid = String(r.ClassID || '').trim();
          const cid = classIdAlias[rawCid] || rawCid;
          const sid = String(r.SubjectID || '').trim();
          const stuId = String(r.StudentID || '').trim();
          if (!eid || !cid || !sid || !stuId) return;
          const b = ensureBucket(eid, cid, sid);
          let compVals = {};
          const rawCJ = String(r.ComponentsJSON || '').trim();
          if (rawCJ) {
            try {
              const parsed = JSON.parse(rawCJ);
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                compVals = parsed;
              }
            } catch (e) {}
          }
          const mObt = String(r.MarksObtained === null || r.MarksObtained === undefined ? '' : r.MarksObtained).trim();
          if (!Object.keys(compVals).length) {
            const inM = String(r.InternalMarks === null || r.InternalMarks === undefined ? '' : r.InternalMarks).trim();
            const exM = String(r.ExternalMarks === null || r.ExternalMarks === undefined ? '' : r.ExternalMarks).trim();
            if (inM !== '' || exM !== '') {
              if (b.components.length >= 2) {
                compVals[b.components[0].key] = inM;
                compVals[b.components[1].key] = exM;
              } else {
                compVals[b.components[0].key] = exM !== '' ? exM : mObt;
              }
            } else if (mObt !== '') {
              compVals[b.components[0].key] = mObt;
            }
          }
          const maxM = Number(r.MaxMarks) || b.total_max || 100;
          const grade = String(r.Grade || '').trim() || computeGrade(mObt, maxM, b.pass_marks);
          b.marks_map[stuId] = { comp_values: compVals, marks: mObt, grade };
          if (r.EnteredBy) b.entered_by = String(r.EnteredBy).trim();
          if (r.UpdatedAt) b.updated_at = String(r.UpdatedAt);
          summary.marks_rows++;
        });
      }

      const markOps = [];
      for (const bk of Object.keys(marksBuckets)) {
        const docData = marksBuckets[bk];
        const docId = `${curYear.year_id}_${docData.exam_id}_${docData.class_id}_${docData.subject_id}`;
        markOps.push({
          ref: getDb().collection('bku_marks').doc(docId),
          data: docData,
          merge: true
        });
      }
      if (markOps.length) await commitBatches(markOps);

      // 13. ExamAttendance restoration (when provided in Full JSON backup)
      if (Array.isArray(wb.examAttendance) && wb.examAttendance.length) {
        const eaOps = [];
        wb.examAttendance.forEach((ea) => {
          if (!ea || !ea.exam_id || !ea.class_id) return;
          const resolvedEaCid = classIdAlias[String(ea.class_id)] || String(ea.class_id);
          const eaDocId = `${curYear.year_id}_${ea.exam_id}_${resolvedEaCid}`;
          eaOps.push({
            ref: getDb().collection('bku_exam_attendance').doc(eaDocId),
            data: { ...ea, class_id: resolvedEaCid, year_id: String(curYear.year_id) },
            merge: true
          });
        });
        if (eaOps.length) await commitBatches(eaOps);
        summary.exam_attendance = eaOps.length;
      }

      return { ok: true, summary };
    },

    async apiFirebaseImportFullJson(auth, backupData) {
      const { settings } = await requireAttAuth(auth, 'admin');
      const curYear = resolveYear(settings, auth.year_id);
      const b = (backupData && typeof backupData === 'object') ? backupData : null;
      if (!b || (!b.attSheets && !b.mkSheets && !b.examAttendance && !b.yearMetaExtras)) {
        throw new Error('Invalid BKU Full JSON Backup file.');
      }
      const combined = {
        ...(b.attSheets || {}),
        ...(b.mkSheets || {}),
        examAttendance: Array.isArray(b.examAttendance) ? b.examAttendance : []
      };
      const impRes = await API.apiFirebaseImportExcel(auth, combined);
      if (b.yearMetaExtras && typeof b.yearMetaExtras === 'object') {
        const extras = b.yearMetaExtras;
        const patch = {};
        if (extras.wing_config && typeof extras.wing_config === 'object') patch.wing_config = extras.wing_config;
        if (Array.isArray(extras.merged_subjects)) patch.merged_subjects = extras.merged_subjects;
        if (extras.student_groups && typeof extras.student_groups === 'object') patch.student_groups = extras.student_groups;
        if (Array.isArray(extras.subject_unlocks)) patch.subject_unlocks = extras.subject_unlocks;
        if (Object.keys(patch).length) await saveYearMeta(curYear.year_id, patch);
      }
      return { ok: true, summary: impRes.summary || {} };
    },

    async apiFirebaseExportData(auth, scope = 'all') {
      const { user, settings } = await requireAttAuth(auth, 'admin');
      const curYear = resolveYear(settings, auth.year_id);
      const yrId = String(curYear.year_id);
      const wantAtt = scope === 'all' || scope === 'attendance';
      const wantMk = scope === 'all' || scope === 'marksheet';

      const uDoc = await getUsersDoc();
      const meta = await getYearMeta(yrId);
      const out = { year_id: yrId, year_label: curYear.year_label || yrId, exported_at: nowIso(), attSheets: {}, mkSheets: {}, examAttendance: [] };

      if (wantAtt) {
        out.attSheets.Users = (uDoc.att_users || []).map((u) => ({
          Username: u.username || '',
          Password: u.password || '',
          Role: u.role || 'teacher',
          DisplayName: u.display_name || ''
        }));

        out.attSheets.Classes = (meta.classes || []).map((c) => ({
          ClassID: c.id || '',
          ClassName: c.class_name || '',
          SectionName: c.section_name || '',
          CreatedAt: c.created_at || ''
        }));

        const allStu = await getAllStudentsForYear(yrId, meta.classes || []);
        const clsById = {};
        (meta.classes || []).forEach((c) => { clsById[c.id] = c; });
        out.attSheets.Students = allStu.map((s) => {
          const c = clsById[s.class_id] || {};
          return {
            StudentID: s.id || '',
            RollNo: s.roll_no || '',
            StudentName: s.name || '',
            ClassID: s.class_id || '',
            ClassName: c.class_name || '',
            SectionName: c.section_name || '',
            Gender: s.gender || '',
            ParentPhone: s.parent_phone || ''
          };
        });

        const attSnap = await getDb().collection('bku_attendance').where('year_id', '==', yrId).get();
        const attRows = [];
        attSnap.forEach((doc) => {
          const d = doc.data() || {};
          const c = clsById[d.class_id] || {};
          const csLabel = c.class_name ? `${c.class_name} - ${c.section_name || ''}` : (d.class_id || '');
          const rMap = d.records || {};
          Object.keys(rMap).forEach((sid) => {
            attRows.push({
              Date: d.date || '',
              ClassID: d.class_id || '',
              ClassSection: csLabel,
              StudentID: sid,
              Status: rMap[sid] || '',
              MarkedBy: d.marked_by || '',
              UpdatedAt: d.updated_at || ''
            });
          });
        });
        out.attSheets.Attendance = attRows;
      }

      if (wantMk) {
        out.mkSheets.Marksheet_Users = (uDoc.mk_users || []).map((u) => ({
          ID: u.id || '',
          TeacherName: u.teacher_name || '',
          Email: u.email || '',
          Phone: u.phone || '',
          Username: u.username || '',
          Password: u.password || '',
          Role: u.role || 'teacher',
          RoleLabel: u.role_label || '',
          AllowedTabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs.join(',') : '',
          Status: u.status || 'Active',
          CreatedAt: u.created_at || ''
        }));

        out.mkSheets.Subjects = (meta.subjects || []).map((s) => ({
          ID: s.id || '',
          SubjectName: s.name || '',
          SortOrder: s.sort_order ?? 999,
          CreatedAt: s.created_at || ''
        }));

        out.mkSheets.Exams = (meta.exams || []).map((e) => ({
          ID: e.id || '',
          ExamName: e.name || '',
          MaxMarks: e.max_marks ?? 100,
          PassMarks: e.pass_marks ?? 35,
          DeadlineAt: e.deadline_at || '',
          CreatedAt: e.created_at || ''
        }));

        out.mkSheets.ClassSubjects = (meta.class_subjects || []).map((cs) => ({
          ID: cs.id || '',
          ClassID: cs.class_id || '',
          ClassSection: cs.class_section || '',
          SubjectID: cs.subject_id || '',
          SubjectName: cs.subject_name || '',
          ExamID: cs.exam_id || 'ALL',
          SortOrder: cs.sort_order ?? 999,
          CreatedAt: cs.created_at || ''
        }));

        out.mkSheets.TeacherSubjects = (meta.teacher_subjects || []).map((ts) => ({
          ID: ts.id || '',
          TeacherID: ts.teacher_id || '',
          TeacherUsername: ts.teacher_username || '',
          TeacherName: ts.teacher_name || '',
          ClassID: ts.class_id || '',
          ClassSection: ts.class_section || '',
          SubjectID: ts.subject_id || '',
          SubjectName: ts.subject_name || '',
          CreatedAt: ts.created_at || ''
        }));

        out.mkSheets.ClassTeachers = (meta.class_teachers || []).map((ct) => ({
          ClassID: ct.class_id || '',
          ClassSection: ct.class_section || '',
          TeacherID: ct.teacher_id || '',
          TeacherUsername: ct.teacher_username || '',
          TeacherName: ct.teacher_name || '',
          UpdatedAt: ct.updated_at || ''
        }));

        const mkSnap = await getDb().collection('bku_marks').where('year_id', '==', yrId).get();
        const schemeRows = [];
        const markRows = [];
        mkSnap.forEach((doc) => {
          const d = doc.data() || {};
          schemeRows.push({
            ExamID: d.exam_id || '',
            ClassID: d.class_id || '',
            SubjectID: d.subject_id || '',
            TotalMax: d.total_max ?? 100,
            PassMarks: d.pass_marks ?? 35,
            ConvertTotalTo: d.convert_total_to ?? 0,
            GradeOnly: d.grade_only ? 'TRUE' : 'FALSE',
            ComponentsJSON: JSON.stringify({
              components: d.components || [],
              convert_total_to: d.convert_total_to || 0,
              grade_only: !!d.grade_only
            }),
            UpdatedBy: d.entered_by || '',
            UpdatedAt: d.updated_at || ''
          });
          const mMap = d.marks_map || {};
          Object.keys(mMap).forEach((sid) => {
            const cell = mMap[sid] || {};
            markRows.push({
              ExamID: d.exam_id || '',
              ClassID: d.class_id || '',
              SubjectID: d.subject_id || '',
              StudentID: sid,
              MarksObtained: cell.marks !== undefined && cell.marks !== null ? cell.marks : '',
              Grade: cell.grade || '',
              ComponentsJSON: cell.comp_values ? JSON.stringify(cell.comp_values) : '',
              UpdatedBy: d.entered_by || '',
              UpdatedAt: d.updated_at || ''
            });
          });
        });
        out.mkSheets.SubjectSchemes = schemeRows;
        out.mkSheets.Marks = markRows;

        if (scope === 'all') {
          const exAttSnap = await getDb().collection('bku_exam_attendance').where('year_id', '==', yrId).get();
          exAttSnap.forEach((doc) => { out.examAttendance.push(doc.data()); });
          out.yearMetaExtras = {
            wing_config: meta.wing_config || null,
            merged_subjects: meta.merged_subjects || [],
            student_groups: meta.student_groups || {},
            subject_unlocks: meta.subject_unlocks || []
          };
        }
      }

      return out;
    },

    // ===== STOCK MANAGEMENT MODULE (v53 Phase 1) =====
    async _ensureStkUsers(uDoc) {
      if (!Array.isArray(uDoc.stk_users) || !uDoc.stk_users.length) {
        uDoc.stk_users = [{
          id: 'STKU_ADMIN',
          full_name: 'Stock Admin',
          email: '',
          phone: '',
          username: 'stockadmin',
          password: 'admin123',
          role: 'admin',
          role_label: 'Stock Admin',
          allowed_tabs: null,
          status: 'Active',
          created_at: nowIso()
        }];
        await saveUsersDoc({ stk_users: uDoc.stk_users });
      }
      return uDoc.stk_users;
    },

    async _requireStkAuth(auth, requiredTab) {
      if (!auth || !auth.username || !auth.password) throw new Error('Stock login required. Please sign in again.');
      const uDoc = await getUsersDoc();
      const users = await this._ensureStkUsers(uDoc);
      const u = users.find(
        (x) => String(x.username).toLowerCase() === String(auth.username).trim().toLowerCase() && String(x.password) === String(auth.password)
      );
      if (!u) throw new Error('Invalid Stock Username or Password.');
      const stLower = String(u.status || 'Active').toLowerCase();
      if (stLower === 'pending' && u.role !== 'admin') {
        throw new Error('Your Request has been submitted. Please wait for admin approval. Otherwise meet Mr.Kalirajan');
      }
      if (stLower !== 'active' && u.role !== 'admin') {
        throw new Error('Your Stock account is Inactive. Contact Stock Admin.');
      }
      if (requiredTab && u.role !== 'admin') {
        if (requiredTab === 'admin') throw new Error('Stock Admin access required.');
        const tabs = Array.isArray(u.allowed_tabs) && u.allowed_tabs.length ? u.allowed_tabs : ['dashboard', 'items', 'stockin', 'stockout', 'reports', 'requests', 'assets'];
        if (!tabs.includes(requiredTab)) throw new Error('Access denied for this Stock section.');
      }
      return {
        user: {
          id: u.id, full_name: u.full_name, email: u.email || '', phone: u.phone || '',
          username: u.username, role: u.role, role_label: u.role_label || (u.role === 'admin' ? 'Stock Admin' : 'Stock User'),
          allowed_tabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs : null,
          status: u.status || 'Active'
        },
        uDoc,
        users
      };
    },

    async _getStockMeta() {
      const ref = getDb().collection('bku_stock').doc('meta');
      const snap = await ref.get();
      if (snap.exists) {
        const d = snap.data() || {};
        return {
          categories: Array.isArray(d.categories) && d.categories.length ? d.categories : ['Stationery', 'Books', 'Uniform', 'Lab Equipment', 'Sports', 'Cleaning', 'Electrical', 'Furniture'],
          items: Array.isArray(d.items) ? d.items : [],
          updated_at: d.updated_at || nowIso()
        };
      }
      const def = {
        categories: ['Stationery', 'Books', 'Uniform', 'Lab Equipment', 'Sports', 'Cleaning', 'Electrical', 'Furniture'],
        items: [],
        updated_at: nowIso()
      };
      await ref.set(def);
      return def;
    },

    async _saveStockMeta(patch) {
      await getDb().collection('bku_stock').doc('meta').set({ ...patch, updated_at: nowIso() }, { merge: true });
    },

    async _getStockTxns() {
      const snap = await getDb().collection('bku_stock_txns').orderBy('created_at', 'desc').get().catch(async () => {
        return await getDb().collection('bku_stock_txns').get();
      });
      const rows = [];
      snap.forEach((doc) => rows.push({ id: doc.id, ...(doc.data() || {}) }));
      rows.sort((a, b) => {
        const dc = String(b.date || '').localeCompare(String(a.date || ''));
        if (dc !== 0) return dc;
        const cc = String(b.created_at || '').localeCompare(String(a.created_at || ''));
        if (cc !== 0) return cc;
        return String(b.id || '').localeCompare(String(a.id || ''));
      });
      return rows;
    },

    async _getStockPhase2() {
      const ref = getDb().collection('bku_stock').doc('phase2');
      const snap = await ref.get();
      if (snap.exists) {
        const d = snap.data() || {};
        return {
          requisitions: Array.isArray(d.requisitions) ? d.requisitions : [],
          assets: Array.isArray(d.assets) ? d.assets : [],
          updated_at: d.updated_at || nowIso()
        };
      }
      const def = { requisitions: [], assets: [], updated_at: nowIso() };
      await ref.set(def);
      return def;
    },

    async _saveStockPhase2(patch) {
      await getDb().collection('bku_stock').doc('phase2').set({ ...patch, updated_at: nowIso() }, { merge: true });
    },

    _localTodayStr() {
      const d = new Date();
      return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
    },

    async _buildStkBootstrap(user, usersList) {
      const meta = await this._getStockMeta();
      const txns = await this._getStockTxns();
      const p2 = await this._getStockPhase2();
      const canUsers = user.role === 'admin' || (Array.isArray(user.allowed_tabs) && user.allowed_tabs.includes('users'));
      const safeUsers = canUsers
        ? (usersList || []).map((u) => ({
            id: u.id, full_name: u.full_name, email: u.email || '', phone: u.phone || '',
            username: u.username, role: u.role, role_label: u.role_label || '',
            allowed_tabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs : null,
            status: u.status || 'Active', created_at: u.created_at || ''
          }))
        : [];
      if (canUsers) {
        const qReqs = await _listPendingSignupRequests('stk');
        const seenU = new Set(safeUsers.map((u) => String(u.username || '').toLowerCase()));
        qReqs.forEach((rq) => {
          if (!seenU.has(String(rq.username || '').toLowerCase())) {
            safeUsers.push({
              id: `REQ:${rq.id}`, full_name: rq.full_name || rq.username,
              email: rq.email || '', phone: rq.phone || '',
              username: rq.username, role: 'user', role_label: 'Stock User',
              allowed_tabs: null, status: 'Pending', created_at: rq.created_at || '',
              from_signup_queue: true
            });
          }
        });
      }
      return {
        user,
        categories: meta.categories,
        items: meta.items,
        txns,
        requisitions: p2.requisitions,
        assets: p2.assets,
        users: safeUsers
      };
    },

    async apiStockLogin(username, password) {
      const authRes = await _ensureFbAuthSignIn('stk', username, password);
      let uDoc;
      try {
        uDoc = await getUsersDoc();
      } catch (err) {
        if (_isPermDenied(err)) {
          if (authRes.ok && authRes.uid) {
            const pend = await _checkPendingSelfStatus('stk', authRes.uid);
            if (pend) {
              const safeP = {
                id: `REQ:${authRes.uid}`, full_name: pend.full_name || username,
                email: pend.email || '', phone: pend.phone || '',
                username: pend.username || username, role: 'user', role_label: 'Stock User',
                allowed_tabs: null, status: 'Pending'
              };
              return {
                ok: true, pending_approval: true, user: safeP,
                bootstrap: { user: safeP, categories: [], items: [], txns: [], requisitions: [], assets: [], users: [], pending_approval: true }
              };
            }
          }
          return { ok: false, error: 'Invalid Stock Username or Password (or account awaiting Admin approval).' };
        }
        throw err;
      }
      const users = await this._ensureStkUsers(uDoc);
      const u = users.find(
        (x) => String(x.username).toLowerCase() === String(username || '').trim().toLowerCase() && String(x.password) === String(password || '')
      );
      if (!u) return { ok: false, error: 'Invalid Stock Username or Password.' };
      if (!authRes.ok && (u.role === 'admin' || String(u.status || 'Active').toLowerCase() === 'active')) {
        const canApp = (u.role === 'admin' || (Array.isArray(u.allowed_tabs) && u.allowed_tabs.includes('users')));
        _autoProvisionOnLogin('stk', u.username, password, {
          portal: 'stk', username: u.username, role: u.role === 'admin' ? 'admin' : 'user',
          can_approve: canApp, user_id: u.id || u.username
        }).catch(() => {});
      }
      const stLower = String(u.status || 'Active').toLowerCase();
      if (stLower !== 'active' && stLower !== 'pending' && u.role !== 'admin') {
        return { ok: false, error: 'Your Stock account is Inactive. Contact Stock Admin.' };
      }
      const safeUser = {
        id: u.id, full_name: u.full_name, email: u.email || '', phone: u.phone || '',
        username: u.username, role: u.role, role_label: u.role_label || (u.role === 'admin' ? 'Stock Admin' : 'Stock User'),
        allowed_tabs: Array.isArray(u.allowed_tabs) ? u.allowed_tabs : null,
        status: u.status || 'Active'
      };
      if (stLower === 'pending' && u.role !== 'admin') {
        return {
          ok: true,
          pending_approval: true,
          user: safeUser,
          bootstrap: { user: safeUser, categories: [], items: [], txns: [], requisitions: [], assets: [], users: [], pending_approval: true }
        };
      }
      const boot = await this._buildStkBootstrap(safeUser, users);
      return { ok: true, user: safeUser, bootstrap: boot };
    },

    async apiStockRegister(payload) {
      const name = String(payload && payload.full_name || '').trim();
      const email = String(payload && payload.email || '').trim().toLowerCase();
      const phone = String(payload && payload.phone || '').trim();
      const uname = String(payload && payload.username || '').trim();
      const pwd = String(payload && payload.password || '').trim();
      if (!name || !uname || pwd.length < 4) throw new Error('Name, Username, and Password (4+ chars) are required.');

      const fbAuth = getAuth();
      let queued = false;
      let fallbackLegacy = !fbAuth;
      if (fbAuth) {
        let signedInTemp = false;
        try {
          const cred = await fbAuth.createUserWithEmailAndPassword(_fbAuthEmail('stk', uname), _fbAuthPass(pwd));
          signedInTemp = true;
          const newUid = cred && cred.user ? cred.user.uid : '';
          if (newUid) {
            await getDb().collection('bku_signup_requests').doc(newUid).set({
              uid: newUid, portal: 'stk', full_name: name, email, phone,
              username: uname, password: pwd, role: 'user', role_label: 'Stock User', status: 'Pending', created_at: nowIso()
            });
            queued = true;
          }
        } catch (authErr) {
          const code = String((authErr && authErr.code) || '');
          if (code === 'auth/email-already-in-use') {
            throw new Error(`Username "${uname}" is already taken.`);
          }
          if (code === 'auth/operation-not-allowed') {
            fallbackLegacy = true;
          } else {
            throw new Error('Could not submit signup request: ' + (authErr.message || code || 'please try again.'));
          }
        } finally {
          if (signedInTemp) {
            try { await fbAuth.signOut(); } catch (_) {}
          }
        }
      }
      if (!queued && fallbackLegacy) {
        await mutateUsersDoc((uDoc) => {
          const users = Array.isArray(uDoc.stk_users) && uDoc.stk_users.length ? uDoc.stk_users.slice() : [{
            id: 'STKU_ADMIN', full_name: 'Stock Admin', email: '', phone: '',
            username: 'stockadmin', password: ['ad','min','123'].join(''), role: 'admin',
            role_label: 'Stock Admin', allowed_tabs: null, status: 'Active', created_at: nowIso()
          }];
          if (users.some((u) => String(u.username).toLowerCase() === uname.toLowerCase())) {
            throw new Error(`Username "${uname}" is already taken.`);
          }
          users.push({
            id: uid('STKU'), full_name: name, email, phone,
            username: uname, password: pwd, role: 'user', role_label: 'Stock User',
            allowed_tabs: null, status: 'Pending', created_at: nowIso()
          });
          return { patch: { stk_users: users } };
        });
      }
      return {
        ok: true, pending_approval: true, username: uname, full_name: name,
        message: 'Your Request has been submitted. Please wait for admin approval. Otherwise meet Mr.Kalirajan'
      };
    },

    async apiStockGetBootstrap(auth) {
      if (!auth || !auth.username || !auth.password) throw new Error('Stock login required. Please sign in again.');
      const uDoc = await getUsersDoc();
      const users = await this._ensureStkUsers(uDoc);
      const u = users.find(
        (x) => String(x.username).toLowerCase() === String(auth.username).trim().toLowerCase() && String(x.password) === String(auth.password)
      );
      if (!u) throw new Error('Invalid Stock Username or Password.');
      if (String(u.status || 'Active').toLowerCase() === 'pending' && u.role !== 'admin') {
        const safePending = {
          id: u.id, full_name: u.full_name, email: u.email || '', phone: u.phone || '',
          username: u.username, role: u.role, role_label: u.role_label || 'Stock User',
          allowed_tabs: null, status: 'Pending'
        };
        return {
          ok: true, pending_approval: true, user: safePending,
          bootstrap: { user: safePending, categories: [], items: [], txns: [], requisitions: [], assets: [], users: [], pending_approval: true }
        };
      }
      const { user } = await this._requireStkAuth(auth);
      const boot = await this._buildStkBootstrap(user, users);
      return { ok: true, user, bootstrap: boot };
    },

    async apiStockAddCategory(auth, name) {
      const { user, users } = await this._requireStkAuth(auth, 'items');
      const cat = String(name || '').trim();
      if (!cat) throw new Error('Category name is required.');
      const metaRef = getDb().collection('bku_stock').doc('meta');
      const defCats = ['Stationery', 'Books', 'Uniform', 'Lab Equipment', 'Sports', 'Cleaning', 'Electrical', 'Furniture'];
      await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(metaRef);
        const d = snap.exists ? (snap.data() || {}) : {};
        const categories = Array.isArray(d.categories) && d.categories.length ? d.categories.slice() : defCats.slice();
        if (categories.some((c) => String(c).toLowerCase() === cat.toLowerCase())) {
          throw new Error(`Category "${cat}" already exists.`);
        }
        categories.push(cat);
        tx.set(metaRef, { categories, updated_at: nowIso() }, { merge: true });
      });
      return { ok: true, message: `Category "${cat}" added.`, bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockSaveItem(auth, payload) {
      const { user, users } = await this._requireStkAuth(auth, 'items');
      const name = String(payload && payload.name || '').trim();
      const category = String(payload && payload.category || 'Stationery').trim();
      const unit = String(payload && payload.unit || 'pcs').trim();
      const minStock = Math.max(0, Number(payload && payload.min_stock) || 0);
      const unitPrice = Math.max(0, Number(payload && payload.unit_price) || 0);
      const location = String(payload && payload.location || '').trim();
      if (!name) throw new Error('Item Name is required.');

      const editId = String(payload && payload.id || '').trim();
      const openStock = Math.max(0, Number(payload && payload.opening_stock) || 0);
      const metaRef = getDb().collection('bku_stock').doc('meta');
      const defCats = ['Stationery', 'Books', 'Uniform', 'Lab Equipment', 'Sports', 'Cleaning', 'Electrical', 'Furniture'];
      const msg = await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(metaRef);
        const d = snap.exists ? (snap.data() || {}) : {};
        const categories = Array.isArray(d.categories) && d.categories.length ? d.categories.slice() : defCats.slice();
        const items = Array.isArray(d.items) ? d.items.slice() : [];
        let resolvedCat = categories.find((c) => String(c).toLowerCase() === category.toLowerCase());
        if (!resolvedCat) { resolvedCat = category; categories.push(category); }
        if (editId) {
          const idx = items.findIndex((x) => x.id === editId);
          if (idx === -1) throw new Error('Item not found.');
          items[idx] = { ...items[idx], name, category: resolvedCat, unit, min_stock: minStock, unit_price: unitPrice, location, updated_at: nowIso() };
          tx.set(metaRef, { categories, items, updated_at: nowIso() }, { merge: true });
          return `Item "${name}" updated.`;
        }
        items.push({
          id: uid('ITM'), name, category: resolvedCat, unit,
          current_stock: openStock, min_stock: minStock, unit_price: unitPrice, location,
          created_by: user.full_name, created_at: nowIso(), updated_at: nowIso()
        });
        tx.set(metaRef, { categories, items, updated_at: nowIso() }, { merge: true });
        return `Item "${name}" added.`;
      });
      return { ok: true, message: msg, bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockDeleteItem(auth, itemId) {
      const { user, users } = await this._requireStkAuth(auth, 'items');
      const metaRef = getDb().collection('bku_stock').doc('meta');
      await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(metaRef);
        const d = snap.exists ? (snap.data() || {}) : {};
        const items = Array.isArray(d.items) ? d.items.slice() : [];
        const next = items.filter((x) => x.id !== String(itemId));
        if (next.length === items.length) throw new Error('Item not found.');
        tx.set(metaRef, { items: next, updated_at: nowIso() }, { merge: true });
      });
      return { ok: true, message: 'Item deleted.', bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockRecordTxn(auth, payload) {
      const type = String(payload && payload.type || 'IN').toUpperCase();
      if (!['IN', 'OUT', 'DAMAGED'].includes(type)) throw new Error('Invalid transaction type.');
      const { user, users } = await this._requireStkAuth(auth, type === 'IN' ? 'stockin' : 'stockout');
      const itemId = String(payload && payload.item_id || '').trim();
      const qty = Number(payload && payload.qty);
      const _nowD = new Date();
      const _localToday = _nowD.getFullYear() + '-' + String(_nowD.getMonth() + 1).padStart(2, '0') + '-' + String(_nowD.getDate()).padStart(2, '0');
      const dateStr = String((payload && payload.date) || _localToday).trim();
      if (!itemId || isNaN(qty) || qty <= 0) throw new Error('Select an Item and enter a valid Quantity > 0.');

      const metaRef = getDb().collection('bku_stock').doc('meta');
      const txnId = uid('STX');
      const txnRef = getDb().collection('bku_stock_txns').doc(txnId);
      const itemSnapInfo = await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(metaRef);
        const d = snap.exists ? (snap.data() || {}) : {};
        const items = Array.isArray(d.items) ? d.items.slice() : [];
        const idx = items.findIndex((x) => x.id === itemId);
        if (idx === -1) throw new Error('Selected item not found.');
        const item = { ...items[idx] };
        const cur = Number(item.current_stock) || 0;
        if (type !== 'IN' && qty > cur) {
          throw new Error(`Insufficient stock! Available: ${cur} ${item.unit}, Requested: ${qty} ${item.unit}`);
        }
        const nextQty = type === 'IN' ? Math.round((cur + qty) * 100) / 100 : Math.round((cur - qty) * 100) / 100;
        item.current_stock = nextQty;
        const unitPrice = payload.unit_price !== '' && payload.unit_price !== undefined ? Math.max(0, Number(payload.unit_price) || 0) : (Number(item.unit_price) || 0);
        if (type === 'IN' && unitPrice > 0) item.unit_price = unitPrice;
        item.updated_at = nowIso();
        items[idx] = item;
        const txn = {
          id: txnId, type, date: dateStr,
          item_id: item.id, item_name: item.name, category: item.category, unit: item.unit,
          qty, unit_price: unitPrice, total_amount: Math.round(qty * unitPrice * 100) / 100,
          party: String(payload && payload.party || '').trim(),
          bill_no: String(payload && payload.bill_no || '').trim(),
          purpose: String(payload && payload.purpose || '').trim(),
          entered_by: user.full_name, created_at: nowIso()
        };
        tx.set(metaRef, { items, updated_at: nowIso() }, { merge: true });
        tx.set(txnRef, txn);
        return { name: item.name, unit: item.unit };
      });
      return { ok: true, message: `Stock ${type} recorded (${qty} ${itemSnapInfo.unit} of ${itemSnapInfo.name}).`, bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockDeleteTxn(auth, txnId) {
      const { user, users } = await this._requireStkAuth(auth, 'reports');
      const ref = getDb().collection('bku_stock_txns').doc(String(txnId));
      const metaRef = getDb().collection('bku_stock').doc('meta');
      await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        if (!snap.exists) throw new Error('Transaction not found.');
        const t = snap.data() || {};
        const mSnap = await tx.get(metaRef);
        const md = mSnap.exists ? (mSnap.data() || {}) : {};
        const items = Array.isArray(md.items) ? md.items.slice() : [];
        const idx = items.findIndex((x) => x.id === t.item_id);
        if (idx !== -1) {
          const item = { ...items[idx] };
          const cur = Number(item.current_stock) || 0;
          const tQty = Number(t.qty || 0);
          if (t.type === 'IN' && cur < tQty) {
            throw new Error(`Cannot delete this IN transaction (${tQty} ${item.unit}): only ${cur} ${item.unit} currently in stock (some already issued).`);
          }
          const rev = t.type === 'IN' ? (cur - tQty) : (cur + tQty);
          item.current_stock = Math.round(rev * 100) / 100;
          item.updated_at = nowIso();
          items[idx] = item;
          tx.set(metaRef, { items, updated_at: nowIso() }, { merge: true });
        }
        tx.delete(ref);
      });
      return { ok: true, message: 'Transaction deleted & stock adjusted.', bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockManageUser(auth, action, payload) {
      const isSelfPwd = (action === 'change_own_password');
      const { user } = await this._requireStkAuth(auth, isSelfPwd ? null : 'users');
      if (isSelfPwd) {
        const np = String(payload && payload.new_password || '').trim();
        if (np.length < 4) throw new Error('New password must be at least 4 characters.');
        const { result: oldPw } = await mutateUsersDoc((ud) => {
          const stk = Array.isArray(ud.stk_users) ? ud.stk_users.slice() : [];
          const idx = stk.findIndex((u) => u.id === user.id);
          if (idx === -1) throw new Error('Account not found.');
          const prev = stk[idx].password;
          stk[idx] = { ...stk[idx], password: np };
          return { patch: { stk_users: stk }, result: prev };
        });
        await _updateAuthUserPassword('stk', user.username, oldPw, np, {
          portal: 'stk', username: user.username, role: user.role === 'admin' ? 'admin' : 'user',
          can_approve: (user.role === 'admin' || (Array.isArray(user.allowed_tabs) && user.allowed_tabs.includes('users'))),
          user_id: user.id, approve: true
        }).catch(() => {});
        return { ok: true, message: 'Password updated successfully!', new_password: np };
      }
      if (action === 'add') {
        const name = String(payload && payload.full_name || '').trim();
        const uname = String(payload && payload.username || '').trim();
        const pwd = String(payload && payload.password || '').trim();
        if (!name || !uname || pwd.length < 4) throw new Error('Name, Username, and Password (4+ chars) are required.');
        const rawTabs = Array.isArray(payload.allowed_tabs) ? payload.allowed_tabs.map((t) => String(t).trim()).filter(Boolean) : null;
        const newStkId = uid('STKU');
        const canApp = Boolean(rawTabs && rawTabs.includes('users'));
        const provRes = await _provisionAuthUser('stk', uname, pwd, {
          portal: 'stk', username: uname, role: 'user', can_approve: canApp, user_id: newStkId, approve: true
        }).catch(() => null);
        const { result: nextUsers } = await mutateUsersDoc((ud) => {
          const stk = Array.isArray(ud.stk_users) ? ud.stk_users.slice() : [];
          if (stk.some((u) => String(u.username).toLowerCase() === uname.toLowerCase())) {
            throw new Error(`Username "${uname}" already exists.`);
          }
          stk.push({
            id: newStkId, auth_uid: (provRes && provRes.ok) ? provRes.uid : '', full_name: name,
            email: String(payload.email || '').trim().toLowerCase(),
            phone: String(payload.phone || '').trim(),
            username: uname, password: pwd, role: 'user',
            role_label: String(payload.role_label || 'Stock User').trim(),
            allowed_tabs: (rawTabs && rawTabs.length) ? rawTabs : null,
            status: 'Active', created_at: nowIso()
          });
          return { patch: { stk_users: stk }, result: stk };
        });
        return { ok: true, message: `Stock User "${name}" created!`, bootstrap: await this._buildStkBootstrap(user, nextUsers) };
      }
      const targetId = String(payload && payload.id || '');
      if (targetId.startsWith('REQ:')) {
        const reqUid = targetId.slice(4);
        const reqRef = getDb().collection('bku_signup_requests').doc(reqUid);
        const reqSnap = await reqRef.get();
        if (!reqSnap.exists) throw new Error('Pending Stock signup request not found.');
        const rq = reqSnap.data() || {};
        if (action === 'delete') {
          await reqRef.delete();
          await _revokeApprovedUid(reqUid);
          const freshU = await getUsersDoc();
          return { ok: true, message: 'Pending Stock request removed.', bootstrap: await this._buildStkBootstrap(user, freshU.stk_users || []) };
        }
        if (action === 'approve') {
          const newId = uid('STKU');
          const { result: nextStk } = await mutateUsersDoc((ud) => {
            const stk = Array.isArray(ud.stk_users) ? ud.stk_users.slice() : [];
            if (stk.some((u) => String(u.username || '').toLowerCase() === String(rq.username || '').toLowerCase())) {
              throw new Error(`Username "${rq.username}" already exists.`);
            }
            stk.push({
              id: newId, auth_uid: reqUid, full_name: rq.full_name || rq.username,
              email: rq.email || '', phone: rq.phone || '',
              username: rq.username, password: rq.password, role: 'user',
              role_label: 'Stock User', allowed_tabs: null, status: 'Active', created_at: rq.created_at || nowIso()
            });
            return { patch: { stk_users: stk }, result: stk };
          });
          await _setApprovedUid(reqUid, { portal: 'stk', username: rq.username, role: 'user', can_approve: false, user_id: newId });
          await reqRef.delete().catch(() => {});
          return { ok: true, message: `${rq.full_name || rq.username} approved!`, bootstrap: await this._buildStkBootstrap(user, nextStk) };
        }
        throw new Error('Approve or Delete this pending request first.');
      }
      if (action === 'edit' && payload && payload.password && String(payload.password).trim().length > 0 && String(payload.password).trim().length < 4) {
        throw new Error('New password must be at least 4 characters.');
      }
      const { result: out } = await mutateUsersDoc((ud) => {
        const stk = Array.isArray(ud.stk_users) ? ud.stk_users.slice() : [];
        const idx = stk.findIndex((u) => u.id === targetId);
        if (idx === -1) throw new Error('Stock user not found.');
        const target = { ...stk[idx] };
        if (action === 'edit') {
          if (target.role === 'admin' && user.role !== 'admin') throw new Error('Only Stock Admin can edit the Admin account.');
          if (payload.full_name !== undefined) target.full_name = String(payload.full_name).trim() || target.full_name;
          if (payload.email !== undefined) target.email = String(payload.email).trim().toLowerCase();
          if (payload.phone !== undefined) target.phone = String(payload.phone).trim();
          if (payload.role_label !== undefined) target.role_label = String(payload.role_label).trim() || 'Stock User';
          if (payload.allowed_tabs !== undefined) {
            const rawTabs = Array.isArray(payload.allowed_tabs) ? payload.allowed_tabs.map((t) => String(t).trim()).filter(Boolean) : null;
            target.allowed_tabs = (rawTabs && rawTabs.length) ? rawTabs : null;
          }
          const oldPw = target.password;
          const changedPw = (payload.password && String(payload.password).trim().length >= 4) ? String(payload.password).trim() : '';
          if (changedPw) target.password = changedPw;
          stk[idx] = target;
          return { patch: { stk_users: stk }, result: { users: stk, msg: `Updated "${target.full_name}".`, pwdSync: changedPw ? { ...target, oldPw } : null, refreshUid: target } };
        }
        if (action === 'approve') {
          target.status = 'Active';
          stk[idx] = target;
          return { patch: { stk_users: stk }, result: { users: stk, msg: `${target.full_name} approved!`, approveUser: { ...target } } };
        }
        if (action === 'toggle_status') {
          if (target.role === 'admin') throw new Error('Cannot deactivate Stock Admin.');
          target.status = (String(target.status || 'Active').toLowerCase() === 'active') ? 'Inactive' : 'Active';
          stk[idx] = target;
          const isAct = target.status === 'Active';
          return { patch: { stk_users: stk }, result: { users: stk, msg: `Status set to ${target.status}.`, approveUser: isAct ? { ...target } : null, revokeUid: isAct ? '' : (target.auth_uid || '') } };
        }
        if (action === 'delete') {
          if (target.role === 'admin') throw new Error('Cannot delete Stock Admin.');
          const delUid = target.auth_uid || '';
          stk.splice(idx, 1);
          return { patch: { stk_users: stk }, result: { users: stk, msg: 'Stock user deleted.', revokeUid: delUid } };
        }
        throw new Error('Unknown Stock user action.');
      });
      if (out.revokeUid) await _revokeApprovedUid(out.revokeUid);
      if (out.approveUser) {
        const au = out.approveUser;
        const canApp = (au.role === 'admin' || (Array.isArray(au.allowed_tabs) && au.allowed_tabs.includes('users')));
        await _provisionAuthUser('stk', au.username, au.password, {
          portal: 'stk', username: au.username, role: au.role === 'admin' ? 'admin' : 'user', can_approve: canApp, user_id: au.id, approve: true
        }).catch(() => {});
      }
      if (out.pwdSync) {
        const ps = out.pwdSync;
        const canApp = (ps.role === 'admin' || (Array.isArray(ps.allowed_tabs) && ps.allowed_tabs.includes('users')));
        await _updateAuthUserPassword('stk', ps.username, ps.oldPw, ps.password, {
          portal: 'stk', username: ps.username, role: ps.role === 'admin' ? 'admin' : 'user', can_approve: canApp, user_id: ps.id, approve: true
        }).catch(() => {});
      } else if (out.refreshUid && out.refreshUid.auth_uid && String(out.refreshUid.status || 'Active').toLowerCase() === 'active') {
        const ru = out.refreshUid;
        await _setApprovedUid(ru.auth_uid, {
          portal: 'stk', username: ru.username, role: ru.role === 'admin' ? 'admin' : 'user',
          can_approve: (ru.role === 'admin' || (Array.isArray(ru.allowed_tabs) && ru.allowed_tabs.includes('users'))),
          user_id: ru.id
        });
      }
      return { ok: true, message: out.msg, bootstrap: await this._buildStkBootstrap(user, out.users) };
    },

    async apiStockSaveRequisition(auth, payload) {
      const { user, users } = await this._requireStkAuth(auth, 'requests');
      const itemId = String((payload && payload.item_id) || '').trim();
      const itemNameInput = String((payload && payload.item_name) || '').trim();
      const qty = Number(payload && payload.qty);
      const dept = String((payload && payload.dept) || '').trim();
      const purpose = String((payload && payload.purpose) || '').trim();
      const urgency = String((payload && payload.urgency) || 'Normal').trim();
      const reqDate = String((payload && payload.date) || this._localTodayStr()).trim();
      if (isNaN(qty) || qty <= 0) throw new Error('Enter a valid quantity > 0.');
      const meta = await this._getStockMeta();
      const it = itemId ? meta.items.find((x) => x.id === itemId) : null;
      const finalName = it ? it.name : itemNameInput;
      if (!finalName) throw new Error('Select an item or enter item name.');
      const p2 = await this._getStockPhase2();
      const rec = {
        id: uid('REQ'),
        date: reqDate,
        item_id: it ? it.id : '',
        item_name: finalName,
        unit: it ? it.unit : String((payload && payload.unit) || 'pcs').trim(),
        qty,
        dept: dept || 'General',
        urgency,
        purpose,
        requested_by: String((payload && payload.requested_by) || user.full_name).trim(),
        status: 'Pending',
        remarks: '',
        created_at: nowIso(),
        updated_at: nowIso()
      };
      const p2Ref = getDb().collection('bku_stock').doc('phase2');
      await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(p2Ref);
        const d = snap.exists ? (snap.data() || {}) : {};
        const requisitions = Array.isArray(d.requisitions) ? d.requisitions.slice() : [];
        requisitions.unshift(rec);
        tx.set(p2Ref, { requisitions, updated_at: nowIso() }, { merge: true });
      });
      return { ok: true, message: `Requisition submitted for ${finalName} (${qty} ${rec.unit}).`, bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockProcessRequisition(auth, reqId, decision, remarks) {
      const { user, users } = await this._requireStkAuth(auth, 'requests');
      const act = String(decision || '').toLowerCase();

      if (act === 'delete' || act === 'approve' || act === 'reject') {
        const p2Ref = getDb().collection('bku_stock').doc('phase2');
        const msg = await getDb().runTransaction(async (tx) => {
          const snap = await tx.get(p2Ref);
          const pd = snap.exists ? (snap.data() || {}) : {};
          const reqs = Array.isArray(pd.requisitions) ? pd.requisitions.slice() : [];
          const rIdx = reqs.findIndex((r) => r.id === String(reqId));
          if (rIdx === -1) throw new Error('Requisition not found.');
          const curRec = { ...reqs[rIdx] };
          if (act === 'delete') {
            if (curRec.status === 'Issued') throw new Error('Issued requisition cannot be deleted (audit record). Undo the transaction in Reports instead.');
            reqs.splice(rIdx, 1);
            tx.set(p2Ref, { requisitions: reqs, updated_at: nowIso() }, { merge: true });
            return 'Requisition deleted.';
          }
          if (act === 'approve') {
            curRec.status = 'Approved';
            curRec.remarks = String(remarks || '').trim();
            curRec.processed_by = user.full_name;
            curRec.updated_at = nowIso();
            reqs[rIdx] = curRec;
            tx.set(p2Ref, { requisitions: reqs, updated_at: nowIso() }, { merge: true });
            return `Requisition approved for ${curRec.item_name}.`;
          }
          curRec.status = 'Rejected';
          curRec.remarks = String(remarks || '').trim();
          curRec.processed_by = user.full_name;
          curRec.updated_at = nowIso();
          reqs[rIdx] = curRec;
          tx.set(p2Ref, { requisitions: reqs, updated_at: nowIso() }, { merge: true });
          return 'Requisition rejected.';
        });
        return { ok: true, message: msg, bootstrap: await this._buildStkBootstrap(user, users) };
      }

      if (act === 'issue') {
        const metaRef = getDb().collection('bku_stock').doc('meta');
        const p2Ref = getDb().collection('bku_stock').doc('phase2');
        const txnId = uid('STX');
        const txnRef = getDb().collection('bku_stock_txns').doc(txnId);
        const info = await getDb().runTransaction(async (tx) => {
          const p2Snap = await tx.get(p2Ref);
          const mSnap = await tx.get(metaRef);
          const pd = p2Snap.exists ? (p2Snap.data() || {}) : {};
          const reqs = Array.isArray(pd.requisitions) ? pd.requisitions.slice() : [];
          const rIdx = reqs.findIndex((r) => r.id === String(reqId));
          if (rIdx === -1) throw new Error('Requisition not found.');
          const curRec = { ...reqs[rIdx] };
          if (curRec.status === 'Issued') throw new Error('Already issued.');
          if (curRec.status === 'Rejected') throw new Error('Cannot issue a rejected requisition.');
          if (!curRec.item_id) throw new Error('Link this request to a Stock Item before issuing.');
          const md = mSnap.exists ? (mSnap.data() || {}) : {};
          const items = Array.isArray(md.items) ? md.items.slice() : [];
          const itIdx = items.findIndex((x) => x.id === curRec.item_id);
          if (itIdx === -1) throw new Error('Linked stock item no longer exists.');
          const it = { ...items[itIdx] };
          const cur = Number(it.current_stock) || 0;
          const qty = Number(curRec.qty) || 0;
          if (qty > cur) throw new Error(`Insufficient stock! Available: ${cur} ${it.unit}, Requested: ${qty} ${it.unit}`);
          it.current_stock = Math.round((cur - qty) * 100) / 100;
          it.updated_at = nowIso();
          items[itIdx] = it;
          const unitPrice = Number(it.unit_price) || 0;
          curRec.status = 'Issued';
          curRec.remarks = String(remarks || '').trim();
          curRec.processed_by = user.full_name;
          curRec.updated_at = nowIso();
          reqs[rIdx] = curRec;
          tx.set(metaRef, { items, updated_at: nowIso() }, { merge: true });
          tx.set(txnRef, {
            id: txnId, type: 'OUT', date: this._localTodayStr(),
            item_id: it.id, item_name: it.name, category: it.category, unit: it.unit,
            qty, unit_price: unitPrice, total_amount: Math.round(qty * unitPrice * 100) / 100,
            party: `${curRec.requested_by} (${curRec.dept || 'General'})`,
            bill_no: curRec.id, purpose: curRec.purpose || 'Staff Requisition Issued',
            entered_by: user.full_name, created_at: nowIso()
          });
          tx.set(p2Ref, { requisitions: reqs, updated_at: nowIso() }, { merge: true });
          return { qty, unit: it.unit, name: it.name };
        });
        return { ok: true, message: `Issued ${info.qty} ${info.unit} of ${info.name} & updated stock!`, bootstrap: await this._buildStkBootstrap(user, users) };
      }

      throw new Error('Unknown requisition action.');
    },

    async apiStockSaveAsset(auth, payload) {
      const { user, users } = await this._requireStkAuth(auth, 'assets');
      const name = String((payload && payload.name) || '').trim();
      if (!name) throw new Error('Asset name is required.');
      const editId = String((payload && payload.id) || '').trim();
      const issuedTo = String((payload && payload.issued_to) || '').trim();
      const status = issuedTo ? 'Issued' : String((payload && payload.status) || 'Available').trim();
      const today = this._localTodayStr();
      const p2Ref = getDb().collection('bku_stock').doc('phase2');
      const msg = await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(p2Ref);
        const pd = snap.exists ? (snap.data() || {}) : {};
        const assets = Array.isArray(pd.assets) ? pd.assets.slice() : [];
        if (editId) {
          const idx = assets.findIndex((a) => a.id === editId);
          if (idx === -1) throw new Error('Asset not found.');
          assets[idx] = {
            ...assets[idx], name,
            tag_code: String((payload && payload.tag_code) || assets[idx].tag_code || '').trim(),
            category: String((payload && payload.category) || 'Equipment').trim(),
            issued_to: issuedTo,
            issue_date: issuedTo ? String((payload && payload.issue_date) || today).trim() : '',
            due_date: issuedTo ? String((payload && payload.due_date) || '').trim() : '',
            condition: String((payload && payload.condition) || 'Good').trim(),
            notes: String((payload && payload.notes) || '').trim(),
            status, updated_at: nowIso()
          };
          tx.set(p2Ref, { assets, updated_at: nowIso() }, { merge: true });
          return `Asset "${name}" updated.`;
        }
        const tag = String((payload && payload.tag_code) || '').trim() || ('BKU-' + String(assets.reduce((mx, a) => { const m = String(a.tag_code || '').match(/^BKU-(\d+)$/i); return m ? Math.max(mx, Number(m[1])) : mx; }, 100) + 1));
        assets.unshift({
          id: uid('AST'), name, tag_code: tag,
          category: String((payload && payload.category) || 'Equipment').trim(),
          issued_to: issuedTo,
          issue_date: issuedTo ? String((payload && payload.issue_date) || today).trim() : '',
          due_date: issuedTo ? String((payload && payload.due_date) || '').trim() : '',
          condition: String((payload && payload.condition) || 'Good').trim(),
          notes: String((payload && payload.notes) || '').trim(),
          status, last_returned_date: '',
          created_by: user.full_name, created_at: nowIso(), updated_at: nowIso()
        });
        tx.set(p2Ref, { assets, updated_at: nowIso() }, { merge: true });
        return `Asset "${name}" added (${tag}).`;
      });
      return { ok: true, message: msg, bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockReturnAsset(auth, assetId, condition, notes) {
      const { user, users } = await this._requireStkAuth(auth, 'assets');
      const p2Ref = getDb().collection('bku_stock').doc('phase2');
      const today = this._localTodayStr();
      const assetName = await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(p2Ref);
        const pd = snap.exists ? (snap.data() || {}) : {};
        const assets = Array.isArray(pd.assets) ? pd.assets.slice() : [];
        const idx = assets.findIndex((a) => a.id === String(assetId));
        if (idx === -1) throw new Error('Asset not found.');
        const a = { ...assets[idx] };
        a.last_returned_from = a.issued_to || '';
        a.last_returned_date = today;
        a.issued_to = ''; a.issue_date = ''; a.due_date = '';
        a.status = 'Available';
        if (condition) a.condition = String(condition).trim();
        if (notes !== undefined && String(notes).trim()) a.notes = String(notes).trim();
        a.updated_at = nowIso();
        assets[idx] = a;
        tx.set(p2Ref, { assets, updated_at: nowIso() }, { merge: true });
        return a.name;
      });
      return { ok: true, message: `Asset "${assetName}" marked as Returned!`, bootstrap: await this._buildStkBootstrap(user, users) };
    },

    async apiStockDeleteAsset(auth, assetId) {
      const { user, users } = await this._requireStkAuth(auth, 'assets');
      const p2Ref = getDb().collection('bku_stock').doc('phase2');
      await getDb().runTransaction(async (tx) => {
        const snap = await tx.get(p2Ref);
        const pd = snap.exists ? (snap.data() || {}) : {};
        const assets = Array.isArray(pd.assets) ? pd.assets.slice() : [];
        const next = assets.filter((a) => a.id !== String(assetId));
        if (next.length === assets.length) throw new Error('Asset not found.');
        tx.set(p2Ref, { assets: next, updated_at: nowIso() }, { merge: true });
      });
      return { ok: true, message: 'Asset deleted.', bootstrap: await this._buildStkBootstrap(user, users) };
    },

    // ===== PERSONAL ASSIST MODULE (v83 — Pure DBMS + Google Drive Links Only, 0 KB Files) =====
    _paDefaultData(user) {
      return {
        owner_id: String(user.id),
        owner_name: user.teacher_name || user.username || '',
        drive_folder_url: '',
        categories: [
          { id: 'cat_personal', name: 'Personal info', color: 'rose' },
          { id: 'cat_aadhar', name: 'Aadhar detail', color: 'indigo' }
        ],
        items: [],
        updated_at: nowIso()
      };
    },

    _paCleanUrl(raw, label) {
      let u = String(raw || '').trim();
      if (!u) return '';
      if (/^data:/i.test(u) || /^javascript:/i.test(u)) {
        throw new Error(`${label} cannot be an embedded file. Please paste a Google Drive link (https://...).`);
      }
      if (/^(drive|docs)\.google\.com\//i.test(u)) {
        u = 'https://' + u;
      }
      if (!/^https?:\/\//i.test(u)) {
        throw new Error(`${label} must start with https:// or http://`);
      }
      if (u.length > 1000) throw new Error(`${label} URL is too long.`);
      return u;
    },

    async _paGetDataDoc(user) {
      const ref = getDb().collection('bku_personal_assist').doc(String(user.id));
      const snap = await ref.get();
      if (!snap.exists) return this._paDefaultData(user);
      const d = snap.data() || {};
      return {
        owner_id: String(user.id),
        owner_name: d.owner_name || user.teacher_name || user.username || '',
        drive_folder_url: String(d.drive_folder_url || ''),
        categories: Array.isArray(d.categories) ? d.categories : [],
        items: Array.isArray(d.items) ? d.items : [],
        updated_at: d.updated_at || ''
      };
    },

    async _paSaveDataDoc(user, data) {
      const clean = {
        owner_id: String(user.id),
        owner_name: user.teacher_name || user.username || '',
        drive_folder_url: String(data.drive_folder_url || ''),
        categories: Array.isArray(data.categories) ? data.categories : [],
        items: Array.isArray(data.items) ? data.items : [],
        updated_at: nowIso()
      };
      await getDb().collection('bku_personal_assist').doc(String(user.id)).set(clean);
      return clean;
    },

    async apiPaLogin(username, password) {
      const authRes = await _ensureFbAuthSignIn('mk', username, password);
      let user;
      try {
        const res = await requireMkAuth({ username, password }, null, true);
        user = res.user;
      } catch (err) {
        if (_isPermDenied(err)) {
          return { ok: false, error: 'Invalid Username or Password (or account awaiting Admin approval).' };
        }
        throw err;
      }
      if (!authRes.ok) {
        const canApp = (user.role === 'admin' || (Array.isArray(user.allowed_tabs) && user.allowed_tabs.includes('teachers')));
        _autoProvisionOnLogin('mk', user.username, password, {
          portal: 'mk', username: user.username, role: user.role === 'admin' ? 'admin' : 'teacher',
          can_approve: canApp, user_id: user.id || user.username
        }).catch(() => {});
      }
      const data = await this._paGetDataDoc(user);
      return { ok: true, user, data };
    },

    async apiPaGetData(auth) {
      const { user } = await requireMkAuth(auth, null, true);
      const data = await this._paGetDataDoc(user);
      return { ok: true, user, data };
    },

    async apiPaSaveDriveLink(auth, driveUrl) {
      const { user } = await requireMkAuth(auth, null, true);
      const cleanUrl = this._paCleanUrl(driveUrl, 'Google Drive folder link');
      const data = await this._paGetDataDoc(user);
      data.drive_folder_url = cleanUrl;
      const saved = await this._paSaveDataDoc(user, data);
      return { ok: true, data: saved };
    },

    async apiPaSaveCategory(auth, payload) {
      const { user } = await requireMkAuth(auth, null, true);
      const p = payload || {};
      const name = String(p.name || '').trim().slice(0, 60);
      if (!name) throw new Error('Category name is required.');
      const allowedColors = ['rose', 'indigo', 'emerald', 'amber', 'violet', 'sky', 'teal', 'fuchsia'];
      const color = allowedColors.includes(String(p.color || '')) ? String(p.color) : 'indigo';
      const data = await this._paGetDataDoc(user);
      const editId = String(p.id || '').trim();
      if (editId) {
        const idx = data.categories.findIndex((c) => c.id === editId);
        if (idx === -1) throw new Error('Category not found.');
        data.categories[idx] = { ...data.categories[idx], name, color };
      } else {
        if (data.categories.length >= 40) throw new Error('Maximum 40 categories allowed.');
        data.categories.push({ id: `cat_${Date.now()}_${Math.floor(Math.random() * 1000)}`, name, color });
      }
      const saved = await this._paSaveDataDoc(user, data);
      return { ok: true, data: saved };
    },

    async apiPaDeleteCategory(auth, categoryId) {
      const { user } = await requireMkAuth(auth, null, true);
      const cid = String(categoryId || '').trim();
      const data = await this._paGetDataDoc(user);
      data.categories = data.categories.filter((c) => c.id !== cid);
      data.items = data.items.filter((it) => it.category_id !== cid);
      const saved = await this._paSaveDataDoc(user, data);
      return { ok: true, data: saved };
    },

    async apiPaSaveItem(auth, payload) {
      const { user } = await requireMkAuth(auth, null, true);
      const p = payload || {};
      const catId = String(p.category_id || '').trim();
      const text = String(p.text || '');
      if (text.length > 2000) throw new Error('Text cannot exceed 2000 characters.');
      const fileUrl = this._paCleanUrl(p.file_url, 'Google Drive file link');
      const fileName = fileUrl ? String(p.file_name || 'Drive File').trim().slice(0, 100) : '';
      if (!text.trim() && !fileUrl) throw new Error('Please enter text or attach a Google Drive file link.');

      const data = await this._paGetDataDoc(user);
      if (!data.categories.some((c) => c.id === catId)) throw new Error('Selected category not found.');
      const editId = String(p.id || '').trim();
      if (editId) {
        const idx = data.items.findIndex((it) => it.id === editId);
        if (idx === -1) throw new Error('Entry not found.');
        data.items[idx] = {
          ...data.items[idx],
          category_id: catId,
          text,
          file_name: fileName,
          file_url: fileUrl,
          updated_at: nowIso()
        };
      } else {
        if (data.items.length >= 250) throw new Error('Maximum 250 entries reached per Personal Assist account.');
        data.items.push({
          id: `pa_${Date.now()}_${Math.floor(Math.random() * 1000)}`,
          category_id: catId,
          text,
          file_name: fileName,
          file_url: fileUrl,
          created_at: nowIso(),
          updated_at: nowIso()
        });
      }
      const saved = await this._paSaveDataDoc(user, data);
      return { ok: true, data: saved };
    },

    async apiPaAttachFile(auth, itemId, fileName, fileUrl) {
      const { user } = await requireMkAuth(auth, null, true);
      const iid = String(itemId || '').trim();
      const cleanUrl = this._paCleanUrl(fileUrl, 'Google Drive file link');
      const cleanName = cleanUrl ? String(fileName || 'Drive File').trim().slice(0, 100) : '';
      const data = await this._paGetDataDoc(user);
      const idx = data.items.findIndex((it) => it.id === iid);
      if (idx === -1) throw new Error('Entry not found.');
      data.items[idx] = {
        ...data.items[idx],
        file_name: cleanName,
        file_url: cleanUrl,
        updated_at: nowIso()
      };
      const saved = await this._paSaveDataDoc(user, data);
      return { ok: true, data: saved };
    },

    async apiPaDeleteItem(auth, itemId) {
      const { user } = await requireMkAuth(auth, null, true);
      const iid = String(itemId || '').trim();
      const data = await this._paGetDataDoc(user);
      data.items = data.items.filter((it) => it.id !== iid);
      const saved = await this._paSaveDataDoc(user, data);
      return { ok: true, data: saved };
    },

    // ===== FIREBASE STORAGE USAGE METER (v86 — Admin Only) =====
    async apiGetFirebaseStorageUsage(auth, portal) {
      if (String(portal || '') === 'marksheet') {
        await requireMkAuth(auth, 'admin', true);
      } else {
        await requireAttAuth(auth, 'admin');
      }
      const db = getDb();
      const enc = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
      const byteLen = (str) => enc ? enc.encode(str).length : (str.length * 2);

      const groups = [
        { key: 'attendance', label: 'Attendance', cols: ['bku_attendance', 'bku_exam_attendance', 'bku_students'] },
        { key: 'marksheet', label: 'Marksheet', cols: ['bku_marks', 'bku_years'] },
        { key: 'stock', label: 'Stock', cols: ['bku_stock', 'bku_stock_txns'] },
        { key: 'personal_assist', label: 'Personal Assist', cols: ['bku_personal_assist'] },
        { key: 'global', label: 'Users & Config', cols: ['bku_global'] }
      ];

      const OVERHEAD_FACTOR = 1.25;
      const LIMIT_BYTES = 1024 * 1024 * 1024; // 1 GiB Spark Free Plan
      let totalDocs = 0;
      let totalRawBytes = 0;

      const failedCols = [];
      const modules = await Promise.all(groups.map(async (g) => {
        let gDocs = 0;
        let gBytes = 0;
        const snaps = await Promise.all(g.cols.map((c) =>
          db.collection(c).get().catch((err) => {
            failedCols.push(`${c}: ${(err && err.message) || 'read failed'}`);
            return null;
          })
        ));
        snaps.forEach((snap) => {
          if (!snap) return;
          snap.forEach((doc) => {
            gDocs += 1;
            let jsonStr = '{}';
            try { jsonStr = JSON.stringify(doc.data() || {}); } catch (_) { jsonStr = '{}'; }
            gBytes += byteLen(jsonStr) + 32 + String(doc.id || '').length;
          });
        });
        totalDocs += gDocs;
        totalRawBytes += gBytes;
        return {
          key: g.key,
          label: g.label,
          docs: gDocs,
          raw_bytes: gBytes,
          estimated_bytes: Math.round(gBytes * OVERHEAD_FACTOR)
        };
      }));

      if (failedCols.length >= 9) {
        throw new Error('Could not read Firebase collections (check internet connection or Firestore quota).');
      }
      const estimatedBytes = Math.round(totalRawBytes * OVERHEAD_FACTOR);
      const usedMb = estimatedBytes / (1024 * 1024);
      const remainingMb = Math.max(0, 1024 - usedMb);
      const percentUsed = Math.min(100, (estimatedBytes / LIMIT_BYTES) * 100);

      return {
        ok: true,
        total_docs: totalDocs,
        raw_bytes: totalRawBytes,
        estimated_bytes: estimatedBytes,
        limit_bytes: LIMIT_BYTES,
        used_mb: Math.round(usedMb * 100) / 100,
        remaining_mb: Math.round(remainingMb * 100) / 100,
        percent_used: Math.round(percentUsed * 100) / 100,
        modules,
        partial_errors: failedCols,
        checked_at: nowIso(),
        console_url: 'https://console.firebase.google.com/project/bku-school-app/firestore/usage'
      };
    },
    // ===== BRINDAVAN'S AI CHUTTI (v88 — Hybrid Local + Gemini Flash API + Teachers Share Code) =====
    async apiAiChuttiGetAdminConfig(auth, portal) {
      if (String(portal || '') === 'marksheet') {
        await requireMkAuth(auth, 'admin', true);
      } else {
        await requireAttAuth(auth, 'admin');
      }
      const ref = getDb().collection('bku_global').doc('ai_chutti');
      const snap = await ref.get();
      const d = snap.exists ? (snap.data() || {}) : {};
      return {
        ok: true,
        enabled: d.enabled !== false,
        share_code: String(d.share_code || 'BKU2026').trim(),
        gemini_api_key: String(d.gemini_api_key || '').trim(),
        gemini_model: String(d.gemini_model || 'gemini-3.5-flash-lite').trim(),
        updated_at: String(d.updated_at || '')
      };
    },

    async apiAiChuttiSaveAdminConfig(auth, portal, payload) {
      if (String(portal || '') === 'marksheet') {
        await requireMkAuth(auth, 'admin', true);
      } else {
        await requireAttAuth(auth, 'admin');
      }
      const p = payload || {};
      const shareCode = String(p.share_code || '').trim().toUpperCase();
      if (!shareCode || shareCode.length < 4 || shareCode.length > 24) {
        throw new Error('Teachers Share Code must be 4 to 24 characters.');
      }
      const model = String(p.gemini_model || 'gemini-3.5-flash-lite').trim();
      const apiKey = String(p.gemini_api_key || '').trim();
      const cfg = {
        enabled: p.enabled !== false,
        share_code: shareCode,
        gemini_api_key: apiKey,
        gemini_model: model || 'gemini-3.5-flash-lite',
        updated_at: nowIso()
      };
      await getDb().collection('bku_global').doc('ai_chutti').set(cfg, { merge: true });
      return { ok: true, config: cfg };
    },

    async apiAiChuttiVerifyCode(shareCode) {
      const code = String(shareCode || '').trim().toUpperCase();
      if (!code) throw new Error('Please enter the Teachers Share Code.');
      const ref = getDb().collection('bku_global').doc('ai_chutti');
      const snap = await ref.get();
      const d = snap.exists ? (snap.data() || {}) : {};
      if (d.enabled === false) {
        throw new Error("BRINDAVAN'S AI CHUTTI is currently disabled by Admin.");
      }
      const expected = String(d.share_code || 'BKU2026').trim().toUpperCase();
      if (code !== expected) {
        throw new Error('Invalid Teachers Share Code. Please check with School Admin.');
      }
      const settings = await getSettingsDoc();
      const curYear = resolveYear(settings, '');
      const meta = await getYearMeta(curYear.year_id);
      return {
        ok: true,
        year_id: curYear.year_id,
        year_label: curYear.year_label || curYear.year_id,
        has_gemini: Boolean(String(d.gemini_api_key || '').trim()),
        gemini_model: String(d.gemini_model || 'gemini-3.5-flash-lite').trim(),
        classes: (meta.classes || []).map((c) => {
          const cn = String(c.class_name || c.name || c.id || '').trim();
          const sn = String(c.section_name || c.section || '').trim();
          const lbl = String(c.class_section || (sn ? `${cn} - ${sn}` : cn)).trim();
          return { id: String(c.id || ''), name: cn, section: sn, label: lbl };
        }),
        exams: (meta.exams || []).map((e) => ({
          id: String(e.id || ''),
          name: String(e.exam_name || e.name || e.title || e.id || ''),
          max_marks: Number(e.max_marks) || 100
        })),
        subjects: (meta.subjects || []).map((s) => ({
          id: String(s.id || ''),
          name: String(s.subject_name || s.name || s.id || '')
        }))
      };
    },

    async apiAiChuttiAskGemini(shareCode, payload) {
      const code = String(shareCode || '').trim().toUpperCase();
      const cfgSnap = await getDb().collection('bku_global').doc('ai_chutti').get();
      const cfg = cfgSnap.exists ? (cfgSnap.data() || {}) : {};
      if (cfg.enabled === false) throw new Error('AI Chutti is disabled by Admin.');
      const expected = String(cfg.share_code || 'BKU2026').trim().toUpperCase();
      if (!code || code !== expected) throw new Error('Invalid Teachers Share Code.');
      const apiKey = String(cfg.gemini_api_key || '').trim();
      if (!apiKey) return { ok: false, reason: 'no_key' };
      const model = String(cfg.gemini_model || 'gemini-3.5-flash-lite').trim();
      const mode = String((payload && payload.mode) || 'parse');
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;

      let sysPrompt = '';
      let userText = '';
      if (mode === 'summarize') {
        sysPrompt = "You are BRINDAVAN'S AI CHUTTI, a warm, concise school ERP assistant. Summarize ONLY the verified JSON facts provided below in natural, friendly Tanglish/English (or Tamil if the question is in Tamil). Never invent or alter any number, name, or grade. Keep it short (3-6 lines max).";
        userText = `Question: ${String(payload.question || '')}
Verified Data: ${JSON.stringify(payload.data || {})}`;
      } else {
        sysPrompt = `You are an expert Tamil, Tanglish, and English voice-intent parser for BRINDAVAN'S KIDS UNIVERSITY School ERP. Teachers often speak casually or with speech-to-text typos (e.g. "FA three"="FA3", "el kay ji"="LKG", "fifth A"="5 - A", "upsent"="absent", "inaki"/"innaikku"="today"). Return STRICT JSON ONLY (no markdown).
Available Classes (use exact label when possible): ${JSON.stringify((payload.classes || []).map((c) => c.label))}
Available Exams (use exact name when possible): ${JSON.stringify((payload.exams || []).map((e) => e.name))}
Today Date (YYYY-MM-DD): ${payload.today || ''}
Return EXACT JSON schema:
{
  "intent": "student_marks" | "class_toppers" | "class_weak" | "class_marks_summary" | "attendance_daily" | "student_attendance" | "school_overview" | "unknown",
  "student_name": "",
  "class_label": "",
  "exam_name": "",
  "date": "",
  "top_n": 3
}`;
        userText = String(payload.question || '');
      }

      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ role: 'user', parts: [{ text: userText }] }],
          systemInstruction: { parts: [{ text: sysPrompt }] },
          generationConfig: {
            temperature: mode === 'summarize' ? 0.35 : 0.05,
            maxOutputTokens: mode === 'summarize' ? 350 : 180
          }
        })
      });
      if (!resp.ok) {
        const errTxt = await resp.text().catch(() => '');
        return { ok: false, reason: `http_${resp.status}`, detail: errTxt.slice(0, 180) };
      }
      const data = await resp.json();
      const text = (((data.candidates || [])[0] || {}).content || {}).parts
        ? data.candidates[0].content.parts.map((p) => p.text || '').join('').trim()
        : '';
      if (mode === 'summarize') {
        return { ok: true, text };
      }
      const cleaned = text.replace(/^```json\s*/i, '').replace(/^```\s*/i, '').replace(/```\s*$/i, '').trim();
      try {
        return { ok: true, spec: JSON.parse(cleaned) };
      } catch (_) {
        return { ok: false, reason: 'bad_json', raw: cleaned.slice(0, 200) };
      }
    },

    async apiAiChuttiQueryData(shareCode, querySpec) {
      const code = String(shareCode || '').trim().toUpperCase();
      const cfgSnap = await getDb().collection('bku_global').doc('ai_chutti').get();
      const cfg = cfgSnap.exists ? (cfgSnap.data() || {}) : {};
      if (cfg.enabled === false) throw new Error('AI Chutti is disabled by Admin.');
      const expected = String(cfg.share_code || 'BKU2026').trim().toUpperCase();
      if (!code || code !== expected) throw new Error('Invalid Teachers Share Code.');

      const settings = await getSettingsDoc();
      const curYear = resolveYear(settings, '');
      const yr = curYear.year_id;
      const meta = await getYearMeta(yr);
      const db = getDb();
      const q = querySpec || {};
      const intent = String(q.intent || 'school_overview');

      const norm = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
      const clsLabel = (c) => {
        const cn = String(c.class_name || c.name || c.id || '').trim();
        const sn = String(c.section_name || c.section || '').trim();
        return String(c.class_section || (sn ? `${cn} - ${sn}` : cn)).trim();
      };
      const editDist = (a, b) => {
        const s = String(a || ''); const t = String(b || '');
        if (!s.length) return t.length; if (!t.length) return s.length;
        const dp = Array.from({ length: s.length + 1 }, (_, i) => [i]);
        for (let j = 1; j <= t.length; j++) dp[0][j] = j;
        for (let i = 1; i <= s.length; i++) {
          for (let j = 1; j <= t.length; j++) {
            dp[i][j] = s[i - 1] === t[j - 1]
              ? dp[i - 1][j - 1]
              : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
          }
        }
        return dp[s.length][t.length];
      };
      const fuzzyFindInList = (list, rawHint) => {
        const h = norm(rawHint);
        if (!h) return null;
        // 1. Exact/substring match first
        const exact = list.find((s) => norm(s.name).includes(h) || (norm(s.name).length >= 3 && h.includes(norm(s.name))));
        if (exact) return exact;
        // 2. Phonetic/typo fuzzy match against first word or full name
        let best = null; let bestScore = 0;
        list.forEach((s) => {
          const full = norm(s.name);
          const first = norm(String(s.name || '').split(/[\s.]+/)[0] || '');
          const candList = [full, first].filter((x) => x.length >= 2);
          candList.forEach((cand) => {
            const maxLen = Math.max(cand.length, h.length);
            if (!maxLen) return;
            const sim = 1 - (editDist(cand, h) / maxLen);
            if (sim > bestScore) { bestScore = sim; best = s; }
          });
        });
        return bestScore >= 0.62 ? best : null;
      };
      const exName = (e) => String(e.exam_name || e.name || e.title || e.id || '').trim();
      const subName = (s) => String(s.subject_name || s.name || s.id || '').trim();

      const matchClass = (hint) => {
        const h = norm(hint);
        if (!h) return null;
        return (meta.classes || []).find((c) => norm(clsLabel(c)) === h)
          || (meta.classes || []).find((c) => norm(clsLabel(c)).includes(h) || h.includes(norm(clsLabel(c))));
      };
      const matchExam = (hint) => {
        const h = norm(hint);
        if (!h) return null;
        return (meta.exams || []).find((e) => norm(exName(e)) === h)
          || (meta.exams || []).find((e) => norm(exName(e)).includes(h) || h.includes(norm(exName(e))));
      };

      // Cache helper in memory per session (keeps Firebase reads super low)
      if (!window.__bkuChuttiCache) window.__bkuChuttiCache = { ts: 0, studentsByClass: {} };
      const cache = window.__bkuChuttiCache;
      if (Date.now() - cache.ts > 5 * 60 * 1000) {
        cache.studentsByClass = {};
        cache.ts = Date.now();
      }
      async function getStuCached(cid) {
        if (cache.studentsByClass[cid]) return cache.studentsByClass[cid];
        const list = await getClassStudentsDoc(yr, cid);
        cache.studentsByClass[cid] = list || [];
        return cache.studentsByClass[cid];
      }

      // 1. SCHOOL OVERVIEW
      if (intent === 'school_overview') {
        return {
          ok: true,
          intent,
          year_label: curYear.year_label || yr,
          total_classes: (meta.classes || []).length,
          total_exams: (meta.exams || []).length,
          total_subjects: (meta.subjects || []).length,
          exams: (meta.exams || []).map(exName),
          classes: (meta.classes || []).map(clsLabel)
        };
      }

      // 2. DAILY ATTENDANCE
      if (intent === 'attendance_daily') {
        const targetDate = normalizeDateStr(q.date || '');
        const cObj = matchClass(q.class_label);
        const targetClasses = cObj ? [cObj] : (meta.classes || []);
        const results = [];
        let totalPresent = 0;
        let totalAbsent = 0;
        let totalStudents = 0;

        await Promise.all(targetClasses.map(async (c) => {
          const cid = String(c.id || '');
          const docId = `${yr}_${targetDate}_${cid}`;
          const snap = await db.collection('bku_attendance').doc(docId).get().catch(() => null);
          if (!snap || !snap.exists) return;
          const d = snap.data() || {};
          const records = d.records || {};
          const stuList = await getStuCached(cid);
          const stuMap = {};
          stuList.forEach((s) => { stuMap[String(s.id)] = s; });
          const absentees = [];
          let pres = 0;
          let abs = 0;
          Object.keys(records).forEach((sid) => {
            if (records[sid] === 'Absent') {
              abs += 1;
              absentees.push(stuMap[sid] ? `${stuMap[sid].name}${stuMap[sid].roll_no ? ' (#' + stuMap[sid].roll_no + ')' : ''}` : sid);
            } else {
              pres += 1;
            }
          });
          totalPresent += pres;
          totalAbsent += abs;
          totalStudents += (pres + abs);
          results.push({
            class_label: clsLabel(c),
            present: pres,
            absent: abs,
            total: pres + abs,
            absentees
          });
        }));

        results.sort((a, b) => a.class_label.localeCompare(b.class_label, undefined, { numeric: true }));
        return {
          ok: true,
          intent,
          date: targetDate,
          class_filter: cObj ? clsLabel(cObj) : 'All Classes',
          marked_classes: results.length,
          total_students: totalStudents,
          total_present: totalPresent,
          total_absent: totalAbsent,
          classes: results
        };
      }

      // 3. STUDENT ATTENDANCE (scans up to 60 latest saved docs for student's class)
      if (intent === 'student_attendance') {
        const sHint = norm(q.student_name);
        if (!sHint) return { ok: false, error: 'Please specify a student name for attendance.' };
        const cObj = matchClass(q.class_label);
        const searchClasses = cObj ? [cObj] : (meta.classes || []);
        let foundStu = null;
        let foundCls = null;
        for (const c of searchClasses) {
          const list = await getStuCached(String(c.id || ''));
          const hit = fuzzyFindInList(list, q.student_name);
          if (hit) { foundStu = hit; foundCls = c; break; }
        }
        if (!foundStu || !foundCls) {
          return { ok: true, intent, found: false, student_query: q.student_name, class_filter: cObj ? clsLabel(cObj) : '' };
        }
        const attSnap = await db.collection('bku_attendance')
          .where('year_id', '==', yr)
          .where('class_id', '==', String(foundCls.id))
          .get()
          .catch(() => db.collection('bku_attendance').where('class_id', '==', String(foundCls.id)).get().catch(() => null));
        let pres = 0;
        let abs = 0;
        const absentDates = [];
        if (attSnap) {
          const docs = [];
          attSnap.forEach((doc) => {
            const d = doc.data() || {};
            if (String(d.year_id || '') === yr) docs.push(d);
          });
          docs.sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
          docs.slice(0, 60).forEach((d) => {
            const st = (d.records || {})[String(foundStu.id)];
            if (st === 'Absent') { abs += 1; absentDates.push(d.date || ''); }
            else if (st === 'Present') { pres += 1; }
          });
        }
        absentDates.sort().reverse();
        const tot = pres + abs;
        return {
          ok: true,
          intent,
          found: true,
          student: { id: foundStu.id, name: foundStu.name, roll_no: foundStu.roll_no || '', class_label: clsLabel(foundCls) },
          present_days: pres,
          absent_days: abs,
          total_days: tot,
          percent: tot ? Math.round((pres / tot) * 1000) / 10 : 0,
          recent_absent_dates: absentDates.slice(0, 10)
        };
      }

      // 4. STUDENT MARKS / CLASS TOPPERS / WEAK / SUMMARY
      if (intent === 'student_marks' || intent === 'class_toppers' || intent === 'class_weak' || intent === 'class_marks_summary') {
        const exObj = matchExam(q.exam_name) || (meta.exams || [])[0] || null;
        if (!exObj) return { ok: false, error: 'No exams configured yet for this academic year.' };
        const eid = String(exObj.id || '');
        const subMap = {};
        (meta.subjects || []).forEach((s) => { subMap[String(s.id)] = subName(s); });

        // Helper to load marks docs for a class+exam
        async function loadClassExamMarks(c) {
          const cid = String(c.id || '');
          const stuList = await getStuCached(cid);
          // Direct doc lookups (exam-specific class_subjects first, then 'ALL' fallback)
          const exSpecific = (meta.class_subjects || []).filter((cs) => String(cs.class_id) === cid && String(cs.exam_id || '') === eid);
          const defCs = (meta.class_subjects || []).filter((cs) => String(cs.class_id) === cid && (!cs.exam_id || cs.exam_id === 'ALL'));
          const chosenCs = exSpecific.length ? exSpecific : defCs;
          const assignedSubIds = Array.from(new Set(chosenCs.map((cs) => String(cs.subject_id))));
          const subIdsToRead = assignedSubIds.length
            ? assignedSubIds
            : (meta.subjects || []).map((s) => String(s.id || '')).filter(Boolean);
          const snaps = await Promise.all(
            subIdsToRead.map((sid) =>
              db.collection('bku_marks').doc(`${yr}_${eid}_${cid}_${sid}`).get().catch(() => null)
            )
          );
          const subDocs = [];
          snaps.forEach((snap) => {
            if (!snap || !snap.exists) return;
            const d = snap.data() || {};
            const sNm = subMap[String(d.subject_id)] || d.subject_id;
            const sNmUp = String(sNm || '').trim().toUpperCase();
            const isRd = sNmUp === 'ENG READING' || sNmUp === 'TAM READING' || sNmUp === 'HIN READING' || sNmUp.includes('READING');
            subDocs.push({
              subject_id: d.subject_id,
              subject_name: sNm,
              total_max: Number(d.convert_total_to) > 0 ? Number(d.convert_total_to) : (Number(d.total_max) || Number(exObj.max_marks) || 100),
              pass_marks: (d.pass_marks !== undefined && d.pass_marks !== null && d.pass_marks !== '') ? Number(d.pass_marks) : 0,
              grade_only: Boolean(d.grade_only || isRd),
              marks_map: d.marks_map || {}
            });
          });
          subDocs.sort((a, b) => a.subject_name.localeCompare(b.subject_name));
          return { stuList, subDocs };
        }

        if (intent === 'student_marks') {
          const sHint = norm(q.student_name);
          if (!sHint) return { ok: false, error: 'Please specify a student name (e.g., "5A Rakshan FA3 marks").' };
          const cObj = matchClass(q.class_label);
          const searchClasses = cObj ? [cObj] : (meta.classes || []);
          let foundStu = null;
          let foundCls = null;
          for (const c of searchClasses) {
            const list = await getStuCached(String(c.id || ''));
            const hit = fuzzyFindInList(list, q.student_name);
            if (hit) { foundStu = hit; foundCls = c; break; }
          }
          if (!foundStu || !foundCls) {
            return { ok: true, intent, found: false, student_query: q.student_name, exam_name: exName(exObj), class_filter: cObj ? clsLabel(cObj) : '' };
          }
          const { subDocs } = await loadClassExamMarks(foundCls);
          const subjects = [];
          let grandTot = 0;
          let grandMax = 0;
          subDocs.forEach((sd) => {
            const rec = sd.marks_map[String(foundStu.id)];
            if (!rec) return;
            const mv = rec.marks;
            const numOk = mv !== '' && mv !== 'AB' && mv !== 'NA' && !isNaN(Number(mv));
            if (numOk && !sd.grade_only) {
              grandTot += Number(mv);
              grandMax += Number(sd.total_max) || 0;
            }
            subjects.push({
              subject: sd.subject_name,
              marks: mv === '' ? '-' : mv,
              max: sd.grade_only ? '-' : sd.total_max,
              grade: rec.grade || '-',
              pass: numOk ? (Number(mv) >= sd.pass_marks) : null
            });
          });
          return {
            ok: true,
            intent,
            found: true,
            exam_name: exName(exObj),
            student: { name: foundStu.name, roll_no: foundStu.roll_no || '', class_label: clsLabel(foundCls) },
            subjects,
            total: Math.round(grandTot * 100) / 100,
            max_total: Math.round(grandMax * 100) / 100,
            percent: grandMax ? Math.round((grandTot / grandMax) * 1000) / 10 : 0
          };
        }

        // Class-level marks queries
        const cObj = matchClass(q.class_label) || (meta.classes || [])[0] || null;
        if (!cObj) return { ok: false, error: 'Please specify a class (e.g., "5A FA3 toppers").' };
        const { stuList, subDocs } = await loadClassExamMarks(cObj);
        const rows = stuList.map((stu) => {
          let tot = 0; let maxT = 0; let fails = 0; let count = 0;
          subDocs.forEach((sd) => {
            if (sd.grade_only) return;
            const rec = sd.marks_map[String(stu.id)];
            if (!rec) return;
            const mv = rec.marks;
            if (mv !== '' && mv !== 'AB' && mv !== 'NA' && !isNaN(Number(mv))) {
              const n = Number(mv);
              tot += n; maxT += sd.total_max; count += 1;
              if (n < sd.pass_marks) fails += 1;
            }
          });
          return {
            name: stu.name,
            roll_no: stu.roll_no || '',
            total: Math.round(tot * 100) / 100,
            max_total: Math.round(maxT * 100) / 100,
            percent: maxT ? Math.round((tot / maxT) * 1000) / 10 : 0,
            fails,
            subjects_counted: count
          };
        }).filter((r) => r.subjects_counted > 0);

        const topN = Math.max(1, Math.min(20, Number(q.top_n) || 3));
        const ranked = rows.filter((r) => r.fails === 0).slice().sort((a, b) => b.percent - a.percent || b.total - a.total);
        const weak = rows.filter((r) => r.fails > 0 || r.percent < 50).sort((a, b) => a.percent - b.percent).slice(0, topN);
        const avgPct = rows.length ? Math.round((rows.reduce((acc, r) => acc + r.percent, 0) / rows.length) * 10) / 10 : 0;

        return {
          ok: true,
          intent,
          exam_name: exName(exObj),
          class_label: clsLabel(cObj),
          students_with_marks: rows.length,
          subjects_saved: subDocs.length,
          class_avg_percent: avgPct,
          toppers: ranked.slice(0, intent === 'class_marks_summary' ? 5 : topN),
          weak_students: weak
        };
      }

      return { ok: false, error: 'Sorry, could not understand that query.' };
    }

  };

  window.bkuFirebaseCall = async function (fnName, ...args) {
    const fn = API[fnName];
    if (typeof fn !== 'function') {
      throw new Error(`Firebase API "${fnName}" is not implemented.`);
    }
    return await fn.apply(API, args);
  };
})();
