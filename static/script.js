(function () {
  const c = document.getElementById('space');
  const ctx = c.getContext('2d');
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  let W, H, DPR, stars = [], px = 0, py = 0, tx = 0, ty = 0, scrollY0 = 0;

  function size() {
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth; H = window.innerHeight;
    c.width = Math.floor(W * DPR); c.height = Math.floor(H * DPR);
    c.style.width = W + 'px'; c.style.height = H + 'px';
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    build();
  }

  function build() {
    const n = Math.min(260, Math.floor((W * H) / 6500));
    stars = [];
    for (let i = 0; i < n; i++) {
      const z = Math.random();
      stars.push({
        x: Math.random() * W,
        y: Math.random() * H,
        z: z,
        r: 0.3 + z * 1.1,
        base: 0.18 + z * 0.55,
        vx: (0.01 + z * 0.06) * (Math.random() > 0.5 ? 1 : -1) * 0.6,
        vy: -(0.008 + z * 0.045),
        tw: Math.random() * Math.PI * 2,
        ts: 0.004 + Math.random() * 0.012,
      });
    }
  }

  window.addEventListener('mousemove', function (e) {
    tx = (e.clientX / W - 0.5);
    ty = (e.clientY / H - 0.5);
  }, { passive: true });
  window.addEventListener('scroll', function () { scrollY0 = window.scrollY; }, { passive: true });

  function frame() {
    ctx.clearRect(0, 0, W, H);
    px += (tx - px) * 0.04;
    py += (ty - py) * 0.04;

    for (const s of stars) {
      s.x += s.vx; s.y += s.vy; s.tw += s.ts;
      if (s.x < -10) s.x = W + 10; if (s.x > W + 10) s.x = -10;
      if (s.y < -10) s.y = H + 10;

      const ox = -px * 28 * s.z;
      const oy = -py * 28 * s.z - scrollY0 * 0.06 * s.z;
      let y = (s.y + oy) % H; if (y < 0) y += H;
      const x = s.x + ox;

      const a = Math.max(0.04, Math.min(1, s.base + Math.sin(s.tw) * 0.18 * (0.4 + s.z)));
      ctx.fillStyle = 'rgba(255,255,255,' + a.toFixed(3) + ')';
      ctx.beginPath();
      ctx.arc(x, y, s.r, 0, Math.PI * 2);
      ctx.fill();
    }
    if (!reduce) requestAnimationFrame(frame);
  }

  window.addEventListener('resize', size, { passive: true });
  size();
  frame();
})();

/* ---------- App ---------- */
function orbit() {
  const DICT = {
    en: {
      h1: 'Find any domain owner.',
      sub: 'RDAP, DNS, SSL history and archive signals in seconds. No signup.',
      scan: 'Scan', scanning: 'Scanning',
      dossier: 'Dossier',
      copy: 'Copy', copied: 'Copied',
      note: 'On-demand public OSINT lookup. No personal contact data stored.',
      l_terms: 'Terms', l_privacy: 'Privacy', l_refund: 'Refund Policy', l_optout: 'Opt-Out',
      close: 'Close',
      b_terms: [
        'These terms are a public offer between ORBITREACH and anyone using the service. Using the scanner or buying a dossier means you accept them.',
        'ORBITREACH compiles publicly available technical records such as RDAP, DNS, certificate transparency logs and web archives. Results are informational and do not guarantee accuracy or ownership.',
        'You agree to use the service for lawful acquisition inquiries only, and not for harassment, spam or fraud.'
      ],
      b_privacy: [
        'Lookups run on demand against public sources. We do not store personal contact data once your session ends.',
        'We keep minimal technical logs (domain queried, time, payment reference) for abuse prevention and accounting.',
        'We never sell data. Payments are handled by a third-party processor.'
      ],
      b_refund: [
        'If a paid dossier contains no usable contact signal, request a refund within 7 days of purchase.',
        'Send refund requests with the domain name to the address below.'
      ],
      b_optout: [
        'If your details appear in a result and you want them removed, write to us from the affected address or include proof of domain control.',
        'We process opt-out and removal requests within 72 hours and suppress the domain from future contact disclosure.',
        'The underlying public records remain with the original registries and archives.'
      ],
    },
    ru: {
      h1: 'Найдите владельца любого домена.',
      sub: 'RDAP, DNS, история SSL и архивные сигналы за секунды. Без регистрации.',
      scan: 'Скан', scanning: 'Сканирование',
      dossier: 'Досье',
      copy: 'Копировать', copied: 'Скопировано',
      note: 'Публичный OSINT-поиск по запросу. Персональные контакты не сохраняются.',
      l_terms: 'Условия', l_privacy: 'Конфиденциальность', l_refund: 'Возврат', l_optout: 'Отказ от данных',
      close: 'Закрыть',
      b_terms: [
        'Эти условия являются публичной офертой между ORBITREACH и любым пользователем сервиса. Использование сканера или покупка досье означает согласие с ними.',
        'ORBITREACH собирает общедоступные технические записи: RDAP, DNS, журналы прозрачности сертификатов и веб-архивы. Результаты носят информационный характер и не гарантируют точность или принадлежность.',
        'Вы обязуетесь использовать сервис только для законных запросов о покупке домена, без преследования, спама и мошенничества.'
      ],
      b_privacy: [
        'Проверки выполняются по запросу к открытым источникам. После завершения сессии мы не храним персональные контактные данные.',
        'Мы храним минимальные технические логи (запрошенный домен, время, платёжный идентификатор) для защиты от злоупотреблений и учёта.',
        'Мы не продаём данные. Платежи обрабатывает сторонний провайдер.'
      ],
      b_refund: [
        'Если в оплаченном досье нет пригодных контактных сигналов, запросите возврат в течение 7 дней с момента покупки.',
        'Отправьте запрос на возврат с названием домена на адрес ниже.'
      ],
      b_optout: [
        'Если ваши данные попали в результат и вы хотите их убрать, напишите нам с затронутого адреса или приложите подтверждение владения доменом.',
        'Запросы на удаление мы обрабатываем в течение 72 часов и исключаем домен из будущей выдачи контактов.',
        'Исходные публичные записи остаются у реестров и архивов.'
      ],
    }
  };

  return {
    lang: 'en',
    domain: '',
    loading: false,
    error: '',
    result: null,
    copied: null,
    modal: null,
    showRaw: false,
    examples: ['kava-sk.com', 'oldforge.org', 'nordpay.io'],

    init() {
      const q = new URLSearchParams(location.search).get('lang');
      let saved = null;
      try { saved = localStorage.getItem('or_lang'); } catch (e) {}
      const nav = (navigator.language || '').toLowerCase().startsWith('ru') ? 'ru' : 'en';
      this.setLang(q === 'ru' || q === 'en' ? q : (saved || nav));

      if (window.Paddle) {
        Paddle.Environment.set('sandbox');
        Paddle.Initialize({
          token: 'test_8252b0777de86cf7de7b5730f79',
          eventCallback: (event) => {
            if (event.name === 'checkout.completed') {
              // Ждём webhook и перечитываем отчёт из кэша уже с правами на просмотр
              setTimeout(() => {
                this.scan();
              }, 2500);
            }
          },
        });
      }
    },

    setLang(l) {
      this.lang = l;
      document.documentElement.lang = l;
      try { localStorage.setItem('or_lang', l); } catch (e) {}
    },

    t(k) {
      const v = DICT[this.lang] && DICT[this.lang][k];
      if (v !== undefined) return v;
      return DICT.en[k] !== undefined ? DICT.en[k] : k;
    },

    async scan() {
      const target = (this.domain || '').trim();
      if (!target) return;

      this.loading = true;
      this.error = '';
      this.result = null;
      this.showRaw = false;

      try {
        const res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain: target }),
        });

        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || `Ошибка сервера (${res.status})`);
        }

        this.result = data;
      } catch (err) {
        this.error = err.message || 'Не удалось выполнить скан';
      } finally {
        this.loading = false;
      }
    },

    async unlockDomain(domain) {
      if (!domain) return;
      this.error = '';

      try {
        const res = await fetch('/api/checkout', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain }),
        });

        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.detail || `Checkout init failed (${res.status})`);
        }

        if (!window.Paddle) {
          throw new Error('Paddle.js не загрузился');
        }

        Paddle.Checkout.open({
          items: [{ priceId: data.price_id, quantity: 1 }],
          customData: {
            domain: data.domain,
            unlock_token: data.unlock_token,
          },
        });
      } catch (err) {
        console.error(err);
        this.error = err.message || 'Ошибка запуска оплаты';
      }
    },

    reportSections() {
      if (!this.result) return [];
      const skip = new Set([
        'domain', 'cache_hit', 'duration_ms', 'summary', 'schema_version',
        'all_emails', 'infra_emails', 'suggested_emails',
        'registrar_contact', 'phones', 'socials',
        'linkedin_profiles', 'linkedin_companies', 'foreign_emails',
        'legal_entities', 'tax_ids', 'mentions',
        'locked', 'unlock_preview'
      ]);
      return Object.entries(this.result)
        .filter(([key, val]) => !skip.has(key) && val !== null && val !== undefined)
        .map(([key, val]) => ({
          key,
          title: key.replace(/_/g, ' ').toUpperCase(),
          value: val,
        }));
    },

    formatValue(val) {
      if (typeof val === 'boolean') return val ? 'Да' : 'Нет';
      if (Array.isArray(val)) {
        if (!val.length) return '—';
        if (typeof val[0] === 'object' && val[0] !== null) return JSON.stringify(val, null, 2);
        return val.join(', ');
      }
      if (typeof val === 'object') return JSON.stringify(val, null, 2);
      return String(val);
    },

    async copy(id, text) {
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement('textarea');
          ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
          document.body.appendChild(ta); ta.select(); document.execCommand('copy');
          document.body.removeChild(ta);
        }
      } catch (e) {}
      this.copied = id;
      setTimeout(() => { if (this.copied === id) this.copied = null; }, 1600);
    },
  };
}