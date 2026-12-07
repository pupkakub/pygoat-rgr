import datetime
from datetime import timezone
import re
import subprocess
from hashlib import md5

import jwt
from django.conf import settings
from django.db import transaction
from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .models import CSRF_user_tbl
from .views import authentication_decorator

# import os

## Mitre top1 | CWE:787

# target zone
FLAG = "NOT_SUPPOSED_TO_BE_ACCESSED"

# target zone end


@authentication_decorator
def mitre_top1(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top1.html")


@authentication_decorator
def mitre_top2(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top2.html")


@authentication_decorator
def mitre_top3(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top3.html")


@authentication_decorator
def mitre_top4(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top4.html")


@authentication_decorator
def mitre_top5(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top5.html")


@authentication_decorator
def mitre_top6(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top6.html")


@authentication_decorator
def mitre_top7(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top7.html")


@authentication_decorator
def mitre_top8(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top8.html")


@authentication_decorator
def mitre_top9(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top9.html")


@authentication_decorator
def mitre_top10(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top10.html")


@authentication_decorator
def mitre_top11(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top11.html")


@authentication_decorator
def mitre_top12(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top12.html")


@authentication_decorator
def mitre_top13(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top13.html")


@authentication_decorator
def mitre_top14(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top14.html")


@authentication_decorator
def mitre_top15(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top15.html")


@authentication_decorator
def mitre_top16(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top16.html")


@authentication_decorator
def mitre_top17(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top17.html")


@authentication_decorator
def mitre_top18(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top18.html")


@authentication_decorator
def mitre_top19(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top19.html")


@authentication_decorator
def mitre_top20(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top20.html")


@authentication_decorator
def mitre_top21(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top21.html")


@authentication_decorator
def mitre_top22(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top22.html")


@authentication_decorator
def mitre_top23(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top23.html")


@authentication_decorator
def mitre_top24(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top24.html")


@authentication_decorator
def mitre_top25(request):
    if request.method == "GET":
        return render(request, "mitre/mitre_top25.html")


CSRF_LAB_COOKIE = "auth_cookiee"
CSRF_LAB_TOKEN_TTL = datetime.timedelta(seconds=300)


def _csrf_lab_user(request):
    token = request.COOKIES.get(CSRF_LAB_COOKIE)
    if not token:
        return None
    try:
        payload = jwt.decode(
            token,
            settings.CSRF_LAB_JWT_SECRET,
            algorithms=["HS256"],
            options={"require": ["exp", "iat", "username"]},
        )
    except jwt.PyJWTError:
        return None
    return CSRF_user_tbl.objects.filter(username=payload["username"]).first()


@authentication_decorator
def csrf_lab_login(request):
    if request.method == "GET":
        return render(request, "mitre/csrf_lab_login.html")
    elif request.method == "POST":
        password = request.POST.get("password", "")
        username = request.POST.get("username", "")
        password = md5(password.encode()).hexdigest()
        User = CSRF_user_tbl.objects.filter(username=username, password=password)
        if User:
            now = datetime.datetime.now(timezone.utc)
            payload = {"username": username, "exp": now + CSRF_LAB_TOKEN_TTL, "iat": now}
            cookie = jwt.encode(payload, settings.CSRF_LAB_JWT_SECRET, algorithm="HS256")
            response = redirect("/mitre/9/lab/transaction")
            response.set_cookie(
                CSRF_LAB_COOKIE,
                cookie,
                max_age=int(CSRF_LAB_TOKEN_TTL.total_seconds()),
                httponly=True,
                samesite="Strict",
                secure=settings.SESSION_COOKIE_SECURE,
            )
            return response
        else:
            return redirect("/mitre/9/lab/login")


@authentication_decorator
def csrf_transfer_monei(request):
    if request.method != "GET":
        return HttpResponse(status=405)
    user = _csrf_lab_user(request)
    if user is None:
        return redirect("/mitre/9/lab/login")
    return render(request, "mitre/csrf_dashboard.html", {"balance": user.balance})


@authentication_decorator
@require_POST
def csrf_transfer_monei_api(request, recipent, amount):
    user = _csrf_lab_user(request)
    if user is None:
        return redirect("/mitre/9/lab/login")
    amount = int(amount)
    if amount > 0 and recipent != user.username:
        with transaction.atomic():
            sender = CSRF_user_tbl.objects.select_for_update().get(pk=user.pk)
            target = CSRF_user_tbl.objects.select_for_update().filter(username=recipent).first()
            if target is not None and amount <= sender.balance:
                sender.balance -= amount
                target.balance += amount
                sender.save(update_fields=["balance"])
                target.save(update_fields=["balance"])
    return redirect("/mitre/9/lab/transaction")


# @authentication_decorator
@csrf_exempt
def mitre_lab_25_api(request):
    if request.method == "POST":
        expression = request.POST.get("expression")
        result = eval(expression)
        return JsonResponse({"result": result})
    else:
        return redirect("/mitre/25/lab/")


@authentication_decorator
def mitre_lab_25(request):
    return render(request, "mitre/mitre_lab_25.html")


@authentication_decorator
def mitre_lab_17(request):
    return render(request, "mitre/mitre_lab_17.html")


def command_out(command):
    process = subprocess.Popen(
        command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return process.communicate()


@csrf_exempt
def mitre_lab_17_api(request):
    if request.method == "POST":
        ip = request.POST.get("ip")
        command = "nmap " + ip
        res, err = command_out(command)
        res = res.decode()
        err = err.decode()
        pattern = "STATE SERVICE.*\\n\\n"
        ports = re.findall(pattern, res, re.DOTALL)[0][14:-2].split("\n")
        return JsonResponse({"raw_res": str(res), "raw_err": str(err), "ports": ports})
