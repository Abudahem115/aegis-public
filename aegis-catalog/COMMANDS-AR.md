# أوامر العرض للدكتور (ورقة جاهزة)

كل الأوامر تُكتب في نافذة **cmd** عادية. ابدأ دائمًا بهذا السطر:

```bat
cd /d C:\Projects\aegis\aegis-catalog
```

بعده تعمل كل الأوامر التالية كما هي.

---

## 1) عرض الكتالوج: العائلات و«الأشكال»

```bat
start C:\Projects\aegis\aegis-catalog
```

| العائلة | ماذا تعني | المصدر | عدد العينات |
|---|---|---|---:|
| CWE-22 | الوصول لملفات خارج المجلد المسموح | OWASP | 168 |
| CWE-78 | حقن أوامر نظام التشغيل | OWASP | 20 |
| CWE-79 | حقن سكربت في صفحة الويب (XSS) | OWASP | 89 |
| CWE-89 | حقن SQL | OWASP | 16 |
| CWE-94 | حقن كود ينفَّذ | OWASP | 53 |
| CWE-330 | أرقام عشوائية ضعيفة | OWASP | 326 |
| CWE-259 | كلمة مرور مكتوبة داخل الكود | عيناتنا | 12 |
| CWE-427 | طرف خارجي يحدد مكان استيراد الكود | عيناتنا | 13 |
| CWE-457 | متغير يُستخدم قبل أن يأخذ قيمة | عيناتنا | 11 |
| CWE-772 | ملف أو مورد يُفتح ولا يُغلق | عيناتنا | 10 |
| CWE-125 | قراءة خارج حدود القائمة | عيناتنا | 7 |

**المجموع 725 عينة.** كل عائلة فيها مجلدان: `vulnerable` (مصابة) و`safe` (سليمة).

**قل:** «عينات OWASP كتبها طرف خارجي، لسنا نحن. والعائلات التي لا توجد لها مجموعة بيانات مستقلة استخدمنا فيها عيناتنا، والكتالوج يصرّح بذلك.»

---

## 2) عينة عشوائية: فحص ثم كشف الحقيقة

```bat
pick.cmd
```

الدكتور يختار العائلة:

```bat
pick.cmd CWE-89
pick.cmd CWE-22
pick.cmd CWE-772
```

**ماذا يحدث:** يعرض الكود، ثم يفحصه مباشرة، و**بعد الفحص فقط** يكشف هل العينة مصابة أم سليمة. في آخر سطر يقول هل طابق الفحص النتيجة المسجلة (`matches recorded yes`).

**إن لم تكتشفها الأداة:** «هذه من الحالات غير المكتشفة المسجلة في الجدول 4.7. الأداة لم تقل إنها آمنة، بل قالت INCONCLUSIVE.»

---

## 3) مشروع عشوائي: فحص + تحليل + إصلاح + اختبارات + تقرير

**يحتاج Docker Desktop مفتوحًا.**

```bat
fix.cmd
```

الدكتور يختار العائلة:

```bat
fix.cmd cwe89
fix.cmd cwe772
fix.cmd cwe457
fix.cmd cwe427
fix.cmd cwe78
fix.cmd cwe79
fix.cmd cwe330
```

**ماذا يحدث:** يختار مشروعًا عشوائيًا من 35 مشروعًا (خمسة لكل عائلة)، وينسخه إلى مجلد جديد فيبقى الأصل سليمًا. ثم يمر بكل المراحل من 01 إلى 19. في المرحلة 18 **اكتب العبارة التي تظهر أمامك بنفسك** (انسخها بالفأرة ثم الصقها). في النهاية يعرض الكود قبل الإصلاح وبعده، والنهاية المتوقعة.

**النهايات الممكنة:**

| ما يظهر | المعنى |
|---|---|
| `DONE` | الثغرة زالت، والمحرك أثبت ذلك بالكامل، والاختبارات نجحت، وأنت وافقت |
| `DONE, COVERAGE PARTIAL` | الثغرة زالت والاختبارات نجحت، لكن التغطية ليست مثبتة بالكامل، والأداة تصرّح بذلك |
| `STOPPED` عند 15 | لا يوجد إصلاح آمن لهذا الشكل، والقرار للإنسان |
| `STOPPED` عند 17 | الإصلاح يزيل الثغرة لكنه يكسر البرنامج، فالأداة ترفض تطبيقه |

**قل:** «في كل عائلة خمسة أشكال: أربعة تُصلح، وواحد ترفضه الأداة عمدًا. الأداة لا تصلح بالقوة، ولا تكتب في الملف إلا بعد إثبات واختبار وموافقة إنسان.»

---

## 4) الأمر نفسه يدويًا: aegis scan

من داخل `C:\Projects\aegis\aegis-catalog` يعمل `aegis` مباشرة.

**فحص فقط:**

```bat
aegis scan C:\Projects\aegis\aegis-catalog\CWE-772-resource-not-released\vulnerable\case_772_v01 --rule-policy development
```

**فحص ثم إصلاح في أمر واحد:** انسخ المشروع أولًا، ثم افحصه. عندما يسأل `Repair these findings now? [y/N]` اكتب `y`:

```bat
xcopy /E /I /Y C:\Projects\aegis\aegis-catalog\repair-variants\cwe89\02-fstring-in-the-call C:\Projects\aegis-demo\sql
aegis scan C:\Projects\aegis-demo\sql --rule-policy development
```

**مشاريع تنتهي بـ DONE (مثبتة بالكامل)، جيدة للعرض:**

```bat
xcopy /E /I /Y C:\Projects\aegis\aegis-catalog\repair-variants\cwe78\01-os-system-concatenation C:\Projects\aegis-demo\cmd
aegis scan C:\Projects\aegis-demo\cmd --rule-policy development

xcopy /E /I /Y C:\Projects\aegis\aegis-catalog\repair-variants\cwe457\04-header-of-a-table C:\Projects\aegis-demo\uninit
aegis scan C:\Projects\aegis-demo\uninit --rule-policy development

xcopy /E /I /Y C:\Projects\aegis\aegis-catalog\repair-variants\cwe427\01-append-input C:\Projects\aegis-demo\importpath
aegis scan C:\Projects\aegis-demo\importpath --rule-policy development
```

**مشروع ترفض الأداة إصلاحه لأنه يكسر البرنامج:**

```bat
xcopy /E /I /Y C:\Projects\aegis\aegis-catalog\repair\repair-cwe94 C:\Projects\aegis-demo\codeinj
aegis scan C:\Projects\aegis-demo\codeinj --rule-policy development
```

لإعادة أي عرض كرر أمر `xcopy` نفسه.

---

## 5) أسئلة متوقعة

**لماذا `--rule-policy development`؟**
السياسة المعتمدة (3.0.0) فيها ست قواعد: CWE-78 (قاعدتان)، وCWE-94، ومنذ مراجعة صاحب المشروع للقواعد في 2026-09-15 أيضًا CWE-457 وCWE-427 وCWE-259. أما 772 و125 و22 و330 و79 و89 فما زالت تجريبية، ولا تعمل إلا مع هذا الخيار، والأداة تعلن ذلك بنفسها في التقرير.

**هل رُوجعت القواعد؟**
نعم. راجع صاحب المشروع بنفسه خمس قواعد (مراجعة غير مستقلة): اعتمد 457 و427 و259. وأبقى 772 تجريبية بسبب مسألة ملكية المورد (`return f`)، و125 تجريبية بسبب تحفّظ على تصنيفها. السجل في `docs/delivery/rule-review-package-2026-09-14.md`.

**لماذا لا يوجد إصلاح لـ CWE-22 وCWE-259؟**
إصلاحهما قرار يخص البرنامج: ما المجلد المسموح؟ وأين تُحفظ كلمة المرور؟ الأداة تكتشفهما وتتوقف عند 15 وتقول ذلك.

**ما معنى COVERAGE PARTIAL؟**
الثغرة زالت، وإعادة الفحص لم تجد شيئًا، والاختبارات نجحت. لكن بعض الاستدعاءات، مثل مكتبات خارجية، لم يستطع المحرك تحليلها. لذلك تطلب الأداة عبارة موافقة مختلفة، ولا نسمّيها «مثبتة».

---

## إن حدثت مشكلة

| المشكلة | الحل |
|---|---|
| `'aegis' is not recognized` | اكتب أولًا `cd /d C:\Projects\aegis\aegis-catalog` |
| `Target path is not a valid, existing directory` | أعطِ مسار **المجلد** لا الملف `.py` |
| النتيجة `INCONCLUSIVE` مع عينة 772 أو 125 أو 22 أو 330 أو 79 أو 89 | أضف `--rule-policy development` |
| توقف عند 17 بسبب Docker | افتح Docker Desktop وانتظر حتى يعمل ثم أعد الأمر |
| `Patch application requires an interactive text terminal` | شغّل الأمر في نافذة cmd عادية، لا عبر ملف أو تحويل مخرجات |
