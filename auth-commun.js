// FORTROX — pages web des liens envoyés par e-mail : reset-password.html (nouveau mot de passe) et email-confirmed.html (e-mail confirmé).
//   Hébergées avec la politique de confidentialité (https://fortrox.github.io/fortrox-privacy/). Copie de travail dans le dépôt du jeu : privacy/.
//   Ces pages ne GARDENT RIEN : le jeton reçu dans le lien sert une fois, il est effacé de la barre d'adresse dès la lecture, et la session ouverte
//   par le lien est refermée (seulement CELLE-CI : scope=local, le jeu reste connecté).
//   Test : scripts/test-pages-compte.mjs (le vrai fichier est exécuté, avec mutations).
(function (racine) {
  'use strict';
  var SUPA_URL = 'https://vkzoktpyftovumxtirja.supabase.co';
  // Clé PUBLIQUE (sb_publishable), la même que celle de l'appli : elle ne donne que les droits d'un visiteur. Jamais une clé secrète ici.
  var CLE_PUBLIQUE = 'sb_publishable_scEJLZCkayxMebM4LFT0uQ_-rN05dZr';
  var MDP_MIN = 8;   // même minimum que l'inscription dans le jeu (src/net/auth.js register)

  // Quelle page traite quel type de lien (Supabase met `type` dans le lien).
  var PAGE_DU_TYPE = { recovery: 'reset-password.html', signup: 'email-confirmed.html', email: 'email-confirmed.html', invite: 'email-confirmed.html', email_change: 'email-confirmed.html' };

  function dec(s) { try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch (e) { return ''; } }

  // Supabase renvoie les infos après « # » (lien classique) ou après « ? » (erreurs, ou modèle d'e-mail avec token_hash). On lit les deux.
  function lireLien(search, hash) {
    var p = {};
    [search, hash].forEach(function (s) {
      String(s || '').replace(/^[?#]/, '').split('&').forEach(function (kv) {
        if (!kv) return;
        var i = kv.indexOf('=');
        var k = dec(i < 0 ? kv : kv.slice(0, i));
        if (k) p[k] = i < 0 ? '' : dec(kv.slice(i + 1));
      });
    });
    return p;
  }

  // Langue : ?lang=fr|en|de|es|it, sinon celle du téléphone ; tout ce qui n'est ni français, ni allemand, ni espagnol, ni italien -> anglais.
  function langue(p, navLang) {
    var l = String((p && p.lang) || navLang || 'en').slice(0, 2).toLowerCase();
    return l === 'fr' || l === 'de' || l === 'es' || l === 'it' ? l : 'en';
  }

  // Lien arrivé sur la MAUVAISE page (ex. adresse par défaut de Supabase) : rend la bonne page, sinon null.
  function aiguillage(p, pageActuelle) {
    if (!p || !(p.access_token || p.token_hash)) return null;
    var bonne = PAGE_DU_TYPE[p.type];
    return bonne && bonne !== pageActuelle ? bonne : null;
  }

  // Appel au service de comptes. Rend toujours { ok, status, body } ; une panne réseau rend { ok:false, status:0 }.
  function fabriqueAppel(fetchFn) {
    return function (chemin, methode, corps, jeton) {
      var h = { 'Content-Type': 'application/json', apikey: CLE_PUBLIQUE };
      if (jeton) h.Authorization = 'Bearer ' + jeton;
      return fetchFn(SUPA_URL + '/auth/v1/' + chemin, { method: methode, headers: h, body: corps ? JSON.stringify(corps) : undefined, cache: 'no-store', referrerPolicy: 'no-referrer' })
        .then(function (r) {
          return r.json().catch(function () { return {}; }).then(function (j) { return { ok: !!r.ok, status: r.status, body: j || {} }; });
        }, function () { return { ok: false, status: 0, body: {} }; });
    };
  }

  // Le lien -> { jeton, type } | { erreur } | null (page ouverte sans lien).
  function sessionDuLien(p, appel) {
    if (p.error || p.error_code) return Promise.resolve({ erreur: 'lien' });
    if (p.access_token) return Promise.resolve({ jeton: p.access_token, type: p.type || '' });
    if (p.token_hash && p.type) {
      return appel('verify', 'POST', { type: p.type, token_hash: p.token_hash }).then(function (r) {
        if (r.ok && r.body && r.body.access_token) return { jeton: r.body.access_token, type: p.type };
        return { erreur: r.status === 0 ? 'reseau' : 'lien' };
      });
    }
    // ?code= : lien « PKCE », lisible seulement par l'appareil qui a fait la demande. Jamais produit par le jeu : on demande un nouveau lien.
    if (p.code) return Promise.resolve({ erreur: 'lien' });
    return Promise.resolve(null);
  }

  // Vérifie puis enregistre le nouveau mot de passe. Rend { ok:true } ou { erreur: court|differents|meme|faible|lien|trop|reseau|inconnu }.
  function changerMotDePasse(jeton, mdp, mdp2, appel) {
    mdp = String(mdp || ''); mdp2 = String(mdp2 || '');
    if (mdp.length < MDP_MIN) return Promise.resolve({ erreur: 'court' });
    if (mdp !== mdp2) return Promise.resolve({ erreur: 'differents' });
    return appel('user', 'PUT', { password: mdp }, jeton).then(function (r) {
      if (r.ok) return { ok: true };
      var code = String((r.body && (r.body.error_code || r.body.code)) || '');
      if (r.status === 0) return { erreur: 'reseau' };
      if (code === 'same_password') return { erreur: 'meme' };
      if (code === 'weak_password') return { erreur: 'faible' };
      if (r.status === 429) return { erreur: 'trop' };
      if (r.status === 401 || r.status === 403 || code === 'session_not_found' || code === 'bad_jwt') return { erreur: 'lien' };
      return { erreur: 'inconnu' };
    });
  }

  // E-mail en partie masqué (relecture du 2026-12-04) : 2 premiers caractères + *** + domaine entier (« lu***@gmail.com ») ; illisible -> ''.
  function masquerEmail(email) {
    var m = /^([^@\s]+)@([^@\s]+\.[^@\s]+)$/.exec(String(email || '').trim());
    if (!m) return '';
    return m[1].slice(0, Math.min(2, Math.max(1, m[1].length - 1))) + '***@' + m[2];
  }

  // E-mail du compte du lien, masqué (GET /auth/v1/user avec le jeton du lien). Échec -> '' (la page fonctionne sans).
  function lireEmailMasque(jeton, appel) {
    if (!jeton) return Promise.resolve('');
    return appel('user', 'GET', null, jeton).then(function (r) { return r.ok && r.body ? masquerEmail(r.body.email) : ''; }, function () { return ''; });
  }

  // Referme la session ouverte par le lien, et SEULEMENT elle (scope=local) : les sessions du jeu restent ouvertes.
  function fermerSession(jeton, appel) {
    if (!jeton) return Promise.resolve();
    return appel('logout?scope=local', 'POST', null, jeton).then(function () {}, function () {});
  }

  // Efface le jeton de la barre d'adresse et de l'historique (garde seulement ?lang=).
  function nettoyerAdresse(loc, hist, p) {
    try { hist.replaceState(null, '', loc.pathname + (p && (p.lang === 'fr' || p.lang === 'en' || p.lang === 'de' || p.lang === 'es' || p.lang === 'it') ? '?lang=' + p.lang : '')); } catch (e) { /* vieux navigateur : rien */ }
  }

  racine.FRX_AUTH = { lireLien: lireLien, langue: langue, aiguillage: aiguillage, fabriqueAppel: fabriqueAppel, sessionDuLien: sessionDuLien,
    changerMotDePasse: changerMotDePasse, fermerSession: fermerSession, masquerEmail: masquerEmail, lireEmailMasque: lireEmailMasque, nettoyerAdresse: nettoyerAdresse, MDP_MIN: MDP_MIN, PAGE_DU_TYPE: PAGE_DU_TYPE };
})(typeof window !== 'undefined' ? window : globalThis);
