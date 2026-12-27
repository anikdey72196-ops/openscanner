/* Lightweight English / Hindi UI strings for OpenScanner Web. */
(function () {
  "use strict";

  const STRINGS = {
    en: {
      toggleButton: "हिन्दी",
      "nav.upload": "Projects",
      "nav.explore": "Explore",
      "nav.ask": "Ask",
      "nav.path": "Path",
      "common.goProjects": "Go to Projects",
      "common.rawMode": "Offline graph output (no AI key needed)",
      "common.showRawGraph": "View matched graph context",
      "common.cancel": "Cancel",
      "common.remove": "Remove",
      "upload.title": "Map any code project visually",
      "upload.lead":
        "Choose a project folder or ZIP archive. OpenScanner checks that it contains real source code — not photos, videos, or random files — then builds an interactive map you can explore and question.",
      "upload.dropTitle": "Drop a project folder or .zip file here",
      "upload.dropNote": "Folders like node_modules, .git, and .venv are skipped automatically.",
      "upload.chooseFolder": "Choose folder",
      "upload.chooseZip": "Choose ZIP",
      "upload.trySample": "Try sample project",
      "upload.localSummary": "Or use a folder path already on this computer",
      "upload.localLabel": "Local project folder path",
      "upload.localSubmit": "Verify & open",
      "upload.savedTitle": "Loaded projects",
      "rules.heading": "What passes verification",
      "rules.copy":
        "Every upload is checked by both file type and real file header bytes before scanning.",
      "rules.acceptLabel": "Accepted",
      "rules.acceptValue":
        "Source code (.py, .js, .ts, .java, .c, .cpp, .go, .rs, .html, .css, and more) with a config file or at least 2 real code files.",
      "rules.blockVideoLabel": "Videos blocked",
      "rules.blockVideoValue": ".mp4, .mov, .avi, .mkv, .webm, .wmv, .flv, .m4v, .3gp, .mts",
      "rules.blockPhotoLabel": "Photos blocked",
      "rules.blockPhotoValue":
        ".jpg, .jpeg, .webp, .bmp, .heic, .raw, .cr2, .nef, .psd, and camera or standalone images.",
      "rules.blockOtherLabel": "Other blocked",
      "rules.blockOtherValue":
        "Audio files, installers/executables, PDF-only folders, empty folders, and files renamed to look like code.",
      "rules.limitLabel": "Size limits",
      "env.graph": "Graph engine",
      "env.llm": "AI explanations",
      "explore.emptyTitle": "No project selected",
      "explore.emptyCopy":
        "Upload a verified code project or load the sample project first to inspect its graph.",
      "explore.build": "Scan project",
      "explore.update": "Re-scan changes",
      "explore.remove": "Remove",
      "explore.canvasHint": "Click any node to inspect it. Drag to pan, scroll to zoom.",
      "explore.resetView": "Reset",
      "explore.hubsTitle": "Most connected symbols",
      "explore.hubsCopy":
        "Start with these central parts of the codebase to understand how everything links together.",
      "explore.notBuiltTitle": "Ready to scan",
      "explore.notBuiltCopy":
        "This project passed validation. Click Scan project above to build its knowledge graph in the background without modifying your files.",
      "explore.symbolsTitle": "Symbol index",
      "explore.searchPlaceholder": "Filter by name or file...",
      "explore.reportTitle": "Full graph summary report",
      "metrics.files": "Files",
      "metrics.nodes": "Symbols",
      "metrics.edges": "Connections",
      "metrics.communities": "Groups",
      "table.symbol": "Symbol",
      "table.file": "File",
      "table.type": "Type",
      "table.links": "Links",
      "table.actions": "Actions",
      "ask.emptyTitle": "Scan a project first",
      "ask.emptyCopy":
        "Once a project is scanned, you can ask questions about its files, classes, and flow.",
      "ask.title": "Ask how this project works",
      "ask.label": "Your question",
      "ask.placeholder": "How does the main entry point connect to storage?",
      "ask.submit": "Get answer",
      "ask.resultTitle": "Answer",
      "path.emptyTitle": "Scan a project first",
      "path.emptyCopy":
        "Pick two functions, classes, or files after scanning to see how they connect.",
      "path.title": "Trace a connection path",
      "path.fromLabel": "From symbol",
      "path.toLabel": "To symbol",
      "path.symbolPlaceholder": "Start typing a symbol...",
      "path.submit": "Trace path",
      "path.resultTitle": "Dependency chain",
      "dialog.deleteTitle": "Remove project?",
    },
    hi: {
      toggleButton: "English",
      "nav.upload": "प्रोजेक्ट",
      "nav.explore": "एक्सप्लोर",
      "nav.ask": "सवाल पूछें",
      "nav.path": "पाथ देखें",
      "common.goProjects": "प्रोजेक्ट पेज पर जाएं",
      "common.rawMode": "ऑफ़लाइन ग्राफ आउटपुट (AI key की जरूरत नहीं)",
      "common.showRawGraph": "संबंधित ग्राफ डेटा देखें",
      "common.cancel": "रद्द करें",
      "common.remove": "हटाएं",
      "upload.title": "किसी भी कोड प्रोजेक्ट को आसानी से समझें",
      "upload.lead":
        "अपना प्रोजेक्ट फ़ोल्डर या ZIP फ़ाइल चुनें। OpenScanner पहले चेक करता है कि यह असली कोड प्रोजेक्ट है — फोटो, वीडियो या दूसरी फ़ाइल नहीं — फिर इसका पूरा मैप बनाता है।",
      "upload.dropTitle": "प्रोजेक्ट फ़ोल्डर या .zip फ़ाइल यहाँ डालें",
      "upload.dropNote": "node_modules, .git और .venv जैसे फ़ोल्डर अपने आप छोड़ दिए जाते हैं।",
      "upload.chooseFolder": "फ़ोल्डर चुनें",
      "upload.chooseZip": "ZIP चुनें",
      "upload.trySample": "सैंपल प्रोजेक्ट चलाएं",
      "upload.localSummary": "या इस कंप्यूटर पर मौजूद फ़ोल्डर पाथ डालें",
      "upload.localLabel": "लोकल प्रोजेक्ट फ़ोल्डर पाथ",
      "upload.localSubmit": "चेक करके खोलें",
      "upload.savedTitle": "लोड किए गए प्रोजेक्ट",
      "rules.heading": "वेरिफिकेशन के नियम",
      "rules.copy":
        "स्कैन से पहले हर फ़ाइल का एक्सटेंशन और असली बाइनरी हेडर चेक किया जाता है।",
      "rules.acceptLabel": "मंजूर",
      "rules.acceptValue":
        "असली सोर्स कोड (.py, .js, .ts, .java, .c, .cpp, .go, .rs, .html, .css आदि) साथ में कम से कम 1 कॉन्फ़िग फ़ाइल या 2 असली कोड फ़ाइलें।",
      "rules.blockVideoLabel": "वीडियो ब्लॉक",
      "rules.blockVideoValue": ".mp4, .mov, .avi, .mkv, .webm, .wmv, .flv, .m4v, .3gp, .mts",
      "rules.blockPhotoLabel": "फोटो ब्लॉक",
      "rules.blockPhotoValue":
        ".jpg, .jpeg, .webp, .bmp, .heic, .raw, .cr2, .nef, .psd और कैमरा/अलग फोटो।",
      "rules.blockOtherLabel": "बाकी ब्लॉक",
      "rules.blockOtherValue":
        "ऑडियो, exe/इंस्टॉलर, केवल PDF वाले फ़ोल्डर, खाली फ़ोल्डर और नाम बदलकर कोड बनाई गई फ़ाइलें।",
      "rules.limitLabel": "साइज़ लिमिट",
      "env.graph": "Graph इंजन",
      "env.llm": "AI जवाब",
      "explore.emptyTitle": "कोई प्रोजेक्ट नहीं चुना गया",
      "explore.emptyCopy":
        "ग्राफ देखने के लिए पहले कोई सही प्रोजेक्ट अपलोड करें या सैंपल प्रोजेक्ट लोड करें।",
      "explore.build": "प्रोजेक्ट स्कैन करें",
      "explore.update": "बदलाव फिर स्कैन करें",
      "explore.remove": "हटाएं",
      "explore.canvasHint": "किसी भी नोड पर क्लिक करें। खिसकाने के लिए ड्रैग, ज़ूम के लिए स्क्रॉल करें।",
      "explore.resetView": "रीसेट",
      "explore.hubsTitle": "सबसे ज़्यादा जुड़े सिंबल",
      "explore.hubsCopy":
        "प्रोजेक्ट कैसे काम करता है, यह समझने के लिए इन मुख्य हिस्सों से शुरुआत करें।",
      "explore.notBuiltTitle": "स्कैन के लिए तैयार",
      "explore.notBuiltCopy":
        "यह प्रोजेक्ट चेक में पास हो गया है। ऊपर 'प्रोजेक्ट स्कैन करें' दबाएं; आपकी असली फ़ाइलें नहीं बदलेंगी।",
      "explore.symbolsTitle": "सिंबल लिस्ट",
      "explore.searchPlaceholder": "नाम या फ़ाइल से खोजें...",
      "explore.reportTitle": "पूरी ग्राफ रिपोर्ट देखें",
      "metrics.files": "फ़ाइलें",
      "metrics.nodes": "सिंबल",
      "metrics.edges": "कनेक्शन",
      "metrics.communities": "ग्रुप",
      "table.symbol": "सिंबल",
      "table.file": "फ़ाइल",
      "table.type": "टाइप",
      "table.links": "लिंक",
      "table.actions": "एक्शन",
      "ask.emptyTitle": "पहले प्रोजेक्ट स्कैन करें",
      "ask.emptyCopy":
        "स्कैन होने के बाद आप फ़ाइलों, क्लास और कोड फ्लो के बारे में सीधे सवाल पूछ सकते हैं।",
      "ask.title": "इस प्रोजेक्ट के बारे में पूछें",
      "ask.label": "आपका सवाल",
      "ask.placeholder": "मुख्य फ़ाइल स्टोरेज से कैसे जुड़ती है?",
      "ask.submit": "जवाब पाएं",
      "ask.resultTitle": "जवाब",
      "path.emptyTitle": "पहले प्रोजेक्ट स्कैन करें",
      "path.emptyCopy":
        "स्कैन के बाद दो फ़ंक्शन, क्लास या फ़ाइलें चुनें और देखें वे कैसे जुड़ी हैं।",
      "path.title": "दो चीज़ों का कनेक्शन पाथ देखें",
      "path.fromLabel": "यहाँ से",
      "path.toLabel": "यहाँ तक",
      "path.symbolPlaceholder": "सिंबल का नाम लिखें...",
      "path.submit": "पाथ खोजें",
      "path.resultTitle": "कनेक्शन चेन",
      "dialog.deleteTitle": "प्रोजेक्ट हटाएं?",
    },
  };

  window.OPENSCANNER_I18N = {
    get(lang, key) {
      const table = STRINGS[lang] || STRINGS.en;
      return table[key] || STRINGS.en[key] || key;
    },
    apply(lang) {
      document.documentElement.lang = lang === "hi" ? "hi" : "en";
      document.querySelectorAll("[data-i18n]").forEach((el) => {
        const key = el.getAttribute("data-i18n");
        if (key) el.textContent = this.get(lang, key);
      });
      document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
        const key = el.getAttribute("data-i18n-placeholder");
        if (key) el.setAttribute("placeholder", this.get(lang, key));
      });
      const btn = document.getElementById("lang-toggle");
      if (btn) btn.textContent = (STRINGS[lang] || STRINGS.en).toggleButton;
    },
  };
})();
