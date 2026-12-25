"""How much personal data does masking miss? Synthetic 50-page documents, 12 pages with data.

Each person appears once, so nothing is rescued by an easier mention elsewhere. Sentences
include plain prose without words such as "name" or "borrower", which are the hard case.
"""
import random
import sys
import time

from aegis import demo, pii

FIRST = "Asha Rohan Meera Gurpreet Fatima Joseph Lakshmi Arjun Tenzin Imran Kavya Subramaniam Ananya Debjani Harpreet Zainab Vaishnavi Biju".split()
LAST = "Menon Kulkarni Nair Singh Sheikh Thomas Iyer Banerjee Lepcha Qureshi Gowda Pillai Deshpande Chatterjee Kaur Ansari Reddy Kurian".split()
FORMS = ["The borrower is {n}, residing at 14 Beach Road, Kozhikode. Aadhaar {a}, PAN {p}.", "Signed in the presence of {n} on the date above. Contact: {t}.",
         "{n} will collect the documents from the branch.", "Mr. {n} (PAN {p}) stands as guarantor.", "Refer disputes to {n}, {e}.",
         "As discussed with {n} last week, the valuation is unchanged.", "Nominee: {N}, mobile {t}", "Payment was delayed because {n} was travelling."]

# written after the page filter was settled, to check it was not tuned to the list above
HELD_OUT = ["Our records show that {n} vacated the flat in March.", "Keys were handed to {n}.", "The site visit was led by {n}, who raised no objection.", "Please copy {N} on all notices.",
            "{n} disputes the closing balance.", "Interest was waived at the request of {n}.", "The late {n} held the original title.", "Cheques drawn by {n} were returned twice."]


def make(seed, forms):
    r = random.Random(seed)
    pages = [demo.FILLER * 5 for _ in range(50)]
    truth = []
    names = r.sample([f"{f} {l}" for f in FIRST for l in LAST], 12)
    for i, n in zip(r.sample(range(50), 12), names):
        p = demo.person(r)
        form = forms[len(truth) % len(forms)]
        s = form.format(n=n, N=n.upper(), a=p["aadhaar"], p=p["pan"], t=p["phone"], e=p["email"])
        pages[i] = demo.FILLER * 2 + s + " " + demo.FILLER * 3
        truth.append((i, form, n.upper() if "{N}" in form else n, [v for k, v in (("a", p["aadhaar"]), ("p", p["pan"]), ("t", p["phone"]), ("e", p["email"])) if "{" + k + "}" in form]))
    return pages, truth


def main(docs, full):
    pii.Names.find(["warm up"])
    for title, forms, triage in [("two-stage", FORMS, True), ("two-stage, held-out sentences", HELD_OUT, True)] + ([("every page", FORMS, False), ("every page, held-out sentences", HELD_OUT, False)] if full else []):
        names = miss = ids = idmiss = scanned = 0
        t, missed, clean_changed = 0, [], 0
        for seed in range(docs):
            pages, truth = make(seed, forms)
            s = time.perf_counter()
            r = pii.mask_pages(pages, pii.Vault(), triage)
            t += time.perf_counter() - s
            scanned += r["stats"]["scanned"]
            where = {x[0] for x in truth}
            clean_changed += sum(a != b for i, (a, b) in enumerate(zip(pages, r["pages"])) if i not in where)
            for i, form, n, vals in truth:
                names += 1
                if any(w in r["pages"][i] for w in n.split()):  # any part of the name left counts as a miss
                    miss += 1
                    missed.append(form)
                ids += len(vals)
                idmiss += sum(v in r["pages"][i] for v in vals)
        print(f"{title}: names missed {miss}/{names}, numbers and emails missed {idmiss}/{ids}, "
              f"pages sent to model {scanned / docs:.0f}/50, {t / docs:.1f} s per document, clean pages altered {clean_changed}/{38 * docs}")
        for f in sorted(set(missed)):
            print(f"    missed x{missed.count(f)}: {f}")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != '--full']  # --full also scans every page, about a minute per document
    main(int(args[0]) if args else 2, '--full' in sys.argv)
