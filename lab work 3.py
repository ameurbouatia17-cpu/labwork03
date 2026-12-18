users = ["Alice", "Bob", "Charlie"]

resource_owners = {"grades.txt": "Alice"}
access_rights = {"grades.txt": {}}

def grant_access(owner, resource, user, permission):
    if resource_owners.get(resource) != owner:
        return "Only the resource owner can grant access."

    if user not in users:
        return "User does not exist."

    if permission not in ("read", "write"):
        return "Permission must be 'read' or 'write'."

    access_rights[resource][user] = permission
    return f"{user} has been granted {permission} access to {resource}."

print(grant_access("Alice", "grades.txt", "Bob", "read"))
print(access_rights)



#02
def check_dac_access(user, resource, permission):
    if resource_owners.get(resource) == user:
        return True

    return access_rights.get(resource, {}).get(user) == permission
result = check_dac_access("Bob", "grades.txt", "read")
print(result)
# part c
# الأدوار وصلاحياتها

role_permissions = {
    "Student": {
        "view_courses",
        "submit_assignment",
        "view_grades",
    },
    "Teacher": {
        "view_courses",
        "view_grades",
        "edit_grades",
    },
    "Administrator": {
        "view_courses",
        "submit_assignment",
        "view_grades",
        "edit_grades",
        "manage_users",
    },
}

# إسناد دور لكل مستخدم
user_roles = {
    "Alice": "Student",
    "Bob": "Teacher",
    "Charlie": "Administrator",
}

def check_rbac_access(user, permission):
    role = user_roles.get(user)

    if role is None:
        return False

    return permission in role_permissions.get(role, set())


# الاختباران المطلوبان
print("Can Student edit grades?",
    check_rbac_access("Alice", "edit_grades"))  # False

print("Can Teacher view grades?",
    check_rbac_access("Bob", "view_grades"))  # True

# part c 
# ترتيب المستويات: المستوى الأعلى يستطيع الوصول إلى المستويات الأدنى
level = {
    "Public": 1,
    "Confidential": 2,
    "Restricted": 3,
}

resource_labels = {
    "course_catalog": "Public",
    "student_records": "Confidential",
    "exam_key": "Restricted",
}

user_clearances = {
    "Alice": "Public",
    "Bob": "Confidential",
    "Charlie": "Restricted",
}

def check_mac_access(user, resource):
    clearance = user_clearances.get(user)
    classification = resource_labels.get(resource)

    if clearance is None or classification is None:
        return False

    return level[clearance] >= level[classification]



# exercise 
import hashlib
import hmac
import secrets

# حساب وهمي وكلمة مرور للاختبار فقط
username = "student_test"
test_password = "Demo-Password-Only-482!"

# توليد ملح عشوائي
salt = secrets.token_bytes(16)

# اشتقاق قيمة التجزئة باستخدام SHA-256 و600,000 تكرار
iterations = 600_000
stored_hash = hashlib.pbkdf2_hmac(
    "sha256",
    test_password.encode("utf-8"),
    salt,
    iterations
)

# بعد إنشاء التجزئة، لا نخزّن كلمة المرور الأصلية.
# البيانات التي نحتفظ بها هي الملح والتجزئة وعدد التكرارات.
account = {
    "username": username,
    "salt": salt,
    "password_hash": stored_hash,
    "iterations": iterations,
}


def verify_password(password, account):
    new_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        account["salt"],
        account["iterations"]
    )

    return hmac.compare_digest(new_hash, account["password_hash"])


# اختبار كلمة المرور الصحيحة والخاطئة
print(verify_password("Demo-Password-Only-482!", account))  # True
print(verify_password("Wrong-Password", account))           # False

# part B

import secrets

# إنشاء رمز من ستة أرقام
otp = f"{secrets.randbelow(1_000_000):06d}"

# محاكاة إرساله إلى المستخدم عبر قناة منفصلة
print(f"رمز التحقق المرسل إليك هو: {otp}")

used = False
max_attempts = 3

for attempt in range(max_attempts):
    entered_code = input("أدخل رمز التحقق: ")

    if used:
        print("رُفض الرمز: لقد استُخدم من قبل.")
        break

    if entered_code == otp:
        print("تم التحقق بنجاح.")
        used = True
        break
    else:
        attempts_left = max_attempts - attempt - 1
        if attempts_left:
            print(f"الرمز غير صحيح. المحاولات المتبقية: {attempts_left}")
        else:
            print("فشل التحقق: انتهت المحاولات الثلاث.")
            
            
#part c 
import hashlib
import hmac
import secrets

# إنشاء حساب وهمي بكلمة مرور للاختبار فقط
test_password = "Demo-Password-482!"

salt = secrets.token_bytes(16)
iterations = 600_000

stored_hash = hashlib.pbkdf2_hmac(
    "sha256",
    test_password.encode("utf-8"),
    salt,
    iterations
)


def verify_password(password):
    entered_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )
    return hmac.compare_digest(entered_hash, stored_hash)


def verify_mfa(password, entered_otp, expected_otp):
    # يجب نجاح التحقق من كلمة المرور والرمز معًا
    password_is_correct = verify_password(password)
    otp_is_correct = hmac.compare_digest(entered_otp, expected_otp)

    return password_is_correct and otp_is_correct


# رمز تجريبي من ستة أرقام
otp = f"{secrets.randbelow(1_000_000):06d}"
print(f"رمز OTP التجريبي: {otp}")

# اختبار الحالات الثلاث
tests = [
    ("كلمة مرور صحيحة ورمز صحيح", test_password, otp),
    ("كلمة مرور صحيحة ورمز خاطئ", test_password, "000000" if otp != "000000" else "000001"),
    ("كلمة مرور خاطئة ورمز صحيح", "Wrong-Password", otp),
]

for description, password, entered_otp in tests:
    access_granted = verify_mfa(password, entered_otp, otp)
    result = "مسموح" if access_granted else "مرفوض"
    print(f"{description}: الوصول {result}")