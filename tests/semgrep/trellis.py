# test cases for trellis.yml: "ruleid" lines must match, "ok" lines must not
import jinja2
from flask import Flask, render_template, render_template_string
from markupsafe import Markup

app = Flask(__name__)


def cases(ev):
    # ruleid: trellis-markup-non-literal
    Markup(ev.raw)
    # ruleid: trellis-markup-non-literal
    Markup("<td>" + ev.raw + "</td>")
    # ok: trellis-markup-non-literal
    Markup("<br>")
    # ruleid: trellis-render-template-string
    render_template_string("<p>{{ m }}</p>", m=ev.message)
    # ok: trellis-render-template-string
    render_template("events.html", ev=ev)


# ruleid: trellis-autoescape-disabled
app.jinja_env.autoescape = False
# ok: trellis-autoescape-disabled
app.jinja_env.autoescape = True
# ruleid: trellis-autoescape-disabled
env = jinja2.Environment(loader=None, autoescape=False)
# ok: trellis-autoescape-disabled
env = jinja2.Environment(autoescape=True)
