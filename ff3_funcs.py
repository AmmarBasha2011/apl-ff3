"""مولّد تلقائياً — مكتبة ff3 لـ APL.

مكتبة ff3 للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية ff3، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

FF3_FUNCS = {
    "ف_3_ف_3_FF_3_سيفير": "ff3.ff3.FF3Cipher",
    "ف_3_ف_3_FF_3_سيفير_ديكريبت": "ff3.ff3.FF3Cipher.decrypt",
    "ف_3_ف_3_FF_3_سيفير_ديكريبت_ويث_تويك": "ff3.ff3.FF3Cipher.decrypt_with_tweak",
    "ف_3_ف_3_FF_3_سيفير_ويث_كوستوم_الفابيت": "ff3.ff3.FF3Cipher.withCustomAlphabet",
    "ف_3_ف_3_FF_3_سيفير_ينكريبت": "ff3.ff3.FF3Cipher.encrypt",
    "ف_3_ف_3_FF_3_سيفير_ينكريبت_ويث_تويك": "ff3.ff3.FF3Cipher.encrypt_with_tweak",
    "ف_3_ف_3_اعكس_نص": "ff3.ff3.reverse_string",
    "ف_3_ف_3_بيرف_تيست_بيرفورمانك": "ff3.ff3_perf.test_performance",
    "ف_3_ف_3_بيرف_تيميت": "ff3.ff3_perf.timeit",
    "ف_3_ف_3_تيست_تيست_FF_3": "ff3.ff3_test.TestFF3",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ايس_يكب": "ff3.ff3_test.TestFF3.test_aes_ecb",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_جيرمان": "ff3.ff3_test.TestFF3.test_german",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ديكريبت_اكفب": "ff3.ff3_test.TestFF3.test_decrypt_acvp",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ديكريبت_كل": "ff3.ff3_test.TestFF3.test_decrypt_all",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ديكود_صحيح": "ff3.ff3_test.TestFF3.test_decode_int",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ديكودينت_سيجنبيت": "ff3.ff3_test.TestFF3.test_decodeint_signbyte",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_كالكولات_P": "ff3.ff3_test.TestFF3.test_calculateP",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_كامل_دومين": "ff3.ff3_test.TestFF3.test_whole_domain",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_كوستوم_الفابيت": "ff3.ff3_test.TestFF3.test_custom_alphabet",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ينكريبت_اكفب": "ff3.ff3_test.TestFF3.test_encrypt_acvp",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ينكريبت_باونداريس": "ff3.ff3_test.TestFF3.test_encrypt_boundaries",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ينكريبت_تويك_56": "ff3.ff3_test.TestFF3.test_encrypt_tweak56",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ينكريبت_كل": "ff3.ff3_test.TestFF3.test_encrypt_all",
    "ف_3_ف_3_تيست_تيست_FF_3_تيست_ينكود_صحيح": "ff3.ff3_test.TestFF3.test_encode_int",
    "ف_3_ف_3_ديكود_صحيح_ر": "ff3.ff3.decode_int_r",
    "ف_3_ف_3_كالكولات_ب": "ff3.ff3.calculate_p",
    "ف_3_ف_3_كالكولات_تويك_64_ف_3_1": "ff3.ff3.calculate_tweak64_ff3_1",
    "ف_3_ف_3_ينكود_صحيح_ر": "ff3.ff3.encode_int_r",
}

FF3_CONSTS = {
    "ف_3_ف_3_BLOCK_SIZE": "ff3.ff3.BLOCK_SIZE",
    "ف_3_ف_3_FF_3_سيفير_RADIX_MAX": "ff3.ff3.FF3Cipher.RADIX_MAX",
    "ف_3_ف_3_FF_3_سيفير_باسي62": "ff3.ff3.FF3Cipher.BASE62",
    "ف_3_ف_3_FF_3_سيفير_باسي62_LEN": "ff3.ff3.FF3Cipher.BASE62_LEN",
    "ف_3_ف_3_FF_3_سيفير_دومين_MIN": "ff3.ff3.FF3Cipher.DOMAIN_MIN",
    "ف_3_ف_3_HALF_TWEAK_LEN": "ff3.ff3.HALF_TWEAK_LEN",
    "ف_3_ف_3_NUM_راوندس": "ff3.ff3.NUM_ROUNDS",
    "ف_3_ف_3_TWEAK_LEN": "ff3.ff3.TWEAK_LEN",
    "ف_3_ف_3_TWEAK_LEN_NEW": "ff3.ff3.TWEAK_LEN_NEW",
}

IMPORT_MODULES = ['ff3', 'ff3.ff3', 'ff3.ff3_perf', 'ff3.ff3_test']
IMPORT_CHECK = r"(?<![\w.])(?:ff3)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

FF3_HELP = [
    "# ff3 - مكتبة ff3 للغة APL",
]

_FF3_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _ff3_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in FF3_CONSTS:
        return FF3_CONSTS[word]
    if word in FF3_FUNCS:
        return FF3_FUNCS[word] + (open_paren or "")
    return match.group(0)


def FF3_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _FF3_TOKEN.sub(_ff3_replace, text)
