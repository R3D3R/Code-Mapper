import subprocess
from flask import Blueprint, request, redirect, render_template_string
from flask_login import login_required
from .db import run_query

bp = Blueprint("shop", __name__)


@bp.route("/item", methods=["GET"])
def item():
    item_id = request.args.get("id")
    rows = run_query("SELECT * FROM items WHERE id = " + item_id)
    return str(rows)


@bp.route("/safe-item")
def safe_item():
    item_id = int(request.args.get("id", "0"))
    return str(run_query("SELECT * FROM items WHERE id = %d" % item_id))


@bp.get("/go")
def go():
    return redirect(request.args["next"])


@bp.route("/admin/ping", methods=["POST"])
@login_required
def ping():
    host = request.form.get("host")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return render_template_string("<pre>" + out.decode() + "</pre>")
