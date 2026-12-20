"""Step 1: build the AuthSentry ontology and save it as authsentry.owl.
(Same job Protege does in the lecture, written in Python so anyone can re-run it.)"""
from owlready2 import (get_ontology, Thing, ObjectProperty, DataProperty,
                       FunctionalProperty, AllDisjoint, ConstrainedDatatype)

onto = get_ontology("http://ist.edu.pk/authsentry.owl")

with onto:
    # ---- Classes (what kinds of things exist) ----
    class Account(Thing): pass
    class AdminAccount(Account): pass
    class NormalAccount(Account): pass
    AllDisjoint([AdminAccount, NormalAccount])          # an account is never both

    class Country(Thing): pass
    class HomeCountry(Country): pass
    class ForeignCountry(Country): pass
    AllDisjoint([HomeCountry, ForeignCountry])

    class LoginActivity(Thing): pass                    # one burst of failed logins
    class Action(Thing): pass
    class LockAccount(Action): pass
    class RequireMFAReset(Action): pass
    class ForcePasswordReset(Action): pass
    class NoAction(Action): pass

    # ---- Properties (how things connect) ----
    class onAccount(LoginActivity >> Account, FunctionalProperty): pass
    class fromCountry(LoginActivity >> Country, FunctionalProperty): pass
    class failedAttempts(DataProperty, FunctionalProperty):
        domain = [LoginActivity]; range = [int]
    class minutesTaken(DataProperty, FunctionalProperty):
        domain = [LoginActivity]; range = [float]
    class hasMFA(DataProperty, FunctionalProperty):
        domain = [Account]; range = [bool]
    class isLocked(DataProperty, FunctionalProperty):
        domain = [Account]; range = [bool]

    # ---- Rules the reasoner works out by itself (defined classes) ----
    class AdminLogin(LoginActivity):
        equivalent_to = [LoginActivity & onAccount.some(AdminAccount)]
    class ForeignLogin(LoginActivity):
        equivalent_to = [LoginActivity & fromCountry.some(ForeignCountry)]
    class LockedAccount(Account):
        equivalent_to = [Account & isLocked.value(True)]
    class MFAAccount(Account):
        equivalent_to = [Account & hasMFA.value(True)]

    # ---- Policy classes (rules that used to live in config files) ----
    class ProtectedAccount(Account): pass          # never auto-locked: an attacker could lock the owner out
    class TrustedIP(Thing): pass                   # never auto-blocked (office, monitoring ...)
    class address(DataProperty, FunctionalProperty):
        domain = [TrustedIP]; range = [str]

    # ---- Incidents: the reasoner classifies them (threat types) ----
    class Incident(Thing): pass
    class riskScore(DataProperty, FunctionalProperty):
        domain = [Incident]; range = [float]
    class distinctAccounts(DataProperty, FunctionalProperty):
        domain = [Incident]; range = [int]
    class succeededAfterFailures(DataProperty, FunctionalProperty):
        domain = [Incident]; range = [bool]
    class targetsAccount(Incident >> Account, FunctionalProperty): pass
    class HighRiskIncident(Incident):                       # same limit as alert_score = 60
        equivalent_to = [Incident & riskScore.some(ConstrainedDatatype(float, min_inclusive=60.0))]
    class SprayingIncident(Incident):                       # same limit as spray_min_accounts = 4
        equivalent_to = [Incident & distinctAccounts.some(ConstrainedDatatype(int, min_inclusive=4))]
    class TakeoverIncident(Incident):
        equivalent_to = [Incident & succeededAfterFailures.value(True)]
    class CriticalIncident(Incident):                       # serious incident that hits an admin account
        equivalent_to = [(HighRiskIncident | TakeoverIncident) & targetsAccount.some(AdminAccount)]

    # ---- Instances (the real data) ----
    HomeCountry("PK")
    for c in ("RU", "BR", "DE"):
        ForeignCountry(c)

    accounts = [  # name, class, hasMFA, isLocked
        ("admin_ali",  AdminAccount,  True,  False),
        ("admin_sara", AdminAccount,  True,  True),    # already locked
        ("admin_omar", AdminAccount,  False, False),   # no MFA enrolled
        ("user_hina",  NormalAccount, False, False),
        ("user_bilal", NormalAccount, False, False),
        ("user_zain",  NormalAccount, False, False),
        ("user_noor",  NormalAccount, False, False),
    ]
    for name, cls, mfa, locked in accounts:
        a = cls(name); a.hasMFA = mfa; a.isLocked = locked
    root = AdminAccount("root"); root.is_a.append(ProtectedAccount); root.hasMFA = False; root.isLocked = False
    t = TrustedIP("ip_10_0_0_5"); t.address = "10.0.0.5"

# ---- Human-readable labels and comments (they show up in Protege) ----
DOC = {Account: "A user account of the managed system.", AdminAccount: "Account with administrator rights. Disjoint from NormalAccount.",
       NormalAccount: "Ordinary user account. Disjoint from AdminAccount.", LockedAccount: "Defined class: an Account whose isLocked value is true (inferred by the reasoner).",
       MFAAccount: "Defined class: an Account with multi-factor authentication enrolled (hasMFA = true).", ProtectedAccount: "Policy: never locked automatically, because an attacker could lock out the owner.",
       TrustedIP: "Policy: an IP address that is never blocked automatically.", Country: "A country a login can come from.", HomeCountry: "The home country; logins from here get no foreign bonus.",
       ForeignCountry: "Any other country; logins from here add risk.", LoginActivity: "One burst of login attempts.", ForeignLogin: "Defined class: a LoginActivity from a ForeignCountry (inferred).",
       AdminLogin: "Defined class: a LoginActivity on an AdminAccount (inferred).", Incident: "A suspected attack seen by the agent.",
       HighRiskIncident: "Defined class: an Incident with riskScore >= 60 (the alert score).", SprayingIncident: "Defined class: an Incident that touches 4 or more different accounts.",
       TakeoverIncident: "Defined class: a login succeeded after many failures.", CriticalIncident: "Defined class: a high-risk or takeover incident that targets an AdminAccount.",
       Action: "Something the agent can do.", LockAccount: "Temporarily lock an account.", RequireMFAReset: "Ask the owner to reset MFA.", ForcePasswordReset: "Force a new password.", NoAction: "Do nothing."}
for _cls, _txt in DOC.items():
    _cls.comment = [_txt]; _cls.label = [_cls.name]
onto.save(file="authsentry.owl", format="rdfxml")
print("Saved authsentry.owl with", len(list(onto.classes())), "classes and",
      len(list(onto.individuals())), "individuals")
