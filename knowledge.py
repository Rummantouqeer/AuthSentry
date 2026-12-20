"""Loads the OWL ontology, runs the HermiT reasoner ONCE, and keeps a fast registry of what it learned."""
import os
from owlready2 import get_ontology, sync_reasoner_hermit, destroy_entity

class Knowledge:
    def __init__(self, owl_path):
        onto = get_ontology("file://" + os.path.abspath(owl_path)).load()
        with onto:
            sync_reasoner_hermit([onto], infer_property_values=False, debug=0)
        self.onto = onto
        self.registry = {}
        for a in onto.Account.instances():
            self.registry[a.name] = {"type": "admin" if onto.AdminAccount in a.is_a else "normal",
                                     "mfa": bool(a.hasMFA), "locked": bool(a.isLocked),
                                     "protected": onto.ProtectedAccount in a.is_a}
        self.home = {c.name for c in onto.HomeCountry.instances()}
        self.foreign = {c.name for c in onto.ForeignCountry.instances()}
        self.trusted_ips = {t.address for t in onto.TrustedIP.instances() if t.address}

    def add_account(self, name, typ):
        """A new account seen in the logs becomes an individual of the ontology (so the reasoner can talk about it)."""
        if self.onto[name] is None:
            with self.onto: (self.onto.AdminAccount if typ == "admin" else self.onto.NormalAccount)(name)

    def classify(self, items):
        """items: [{risk, distinct, succeeded, account}] -> for each, the incident classes the REASONER infers."""
        o, made = self.onto, []
        with o:
            for k, it in enumerate(items):
                i = o.Incident(f"tmp_incident_{k}")
                i.riskScore = float(it["risk"]); i.distinctAccounts = int(it.get("distinct", 1))
                i.succeededAfterFailures = bool(it.get("succeeded", False))
                if it.get("account") and o[it["account"]] is not None: i.targetsAccount = o[it["account"]]
                made.append(i)
            sync_reasoner_hermit([o], infer_property_values=False, debug=0)
        names = {"HighRiskIncident", "SprayingIncident", "TakeoverIncident", "CriticalIncident"}
        out = [{c.name for c in i.is_a if getattr(c, "name", None) in names} for i in made]
        for i in made: destroy_entity(i)
        return out
