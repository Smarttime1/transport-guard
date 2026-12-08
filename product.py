PRODUCT = {'slug': 'transport-guard',
 'name': 'Transport Guard',
 'pitch_ar': 'يقرأ مدة فرض HTTPS من HSTS بعد تغييرات النطاق أو الوكيل العكسي، ويبيّن إن كانت '
             'العينة فعلاً من HTTPS.',
 'mission_ar': 'انتقل الموقع إلى موازن تحميل جديد والـHTTPS يشتغل. راجع هل ردّ العينة يحافظ على '
               'سياسة HSTS أو يتراجع عنها رغم الاتصال المشفّر.',
 'interpret_ar': 'الترويسة الموجودة ترسل max-age=0 على HTTPS، وهذا يطلب من المتصفح إنهاء سياسة '
                 'HSTS المخزنة لهذا المضيف.',
 'next_ar': 'أعد ضبط مدة HSTS غير صفرية بعد التأكد أن المضيف يدعم HTTPS باستمرار.',
 'limit_ar': 'لا يتحقق من الشهادات أو إعدادات DNS أو التسجيل في قائمة preload أو جاهزية النطاقات '
             'الفرعية.',
 'target': 'medium',
 'group': 'web',
 'group_ar': 'أمن الويب',
 'format_ar': 'ترويسات HTTP نصية محفوظة، أو JSON فيه headers وscheme (اختياري: http أو https)',
 'example': 'examples/hsts-audit.json',
 'command': 'hsts-audit',
 'view_title': 'عمر سياسة النقل المشفّر',
 'view_metrics': [['max_age_seconds', 'ثواني صلاحية HSTS'],
                  ['includes_subdomains', 'يشمل النطاقات الفرعية'],
                  ['preload_flag', 'طلب التسجيل المسبق']]}
