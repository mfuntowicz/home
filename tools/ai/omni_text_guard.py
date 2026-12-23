"""Local, inert French text guard for the synthetic G1 home. No case IDs or expectations.

>>> normalize("  N’ALLUME   pas la LUMIÈRE près du CANAPÉ !")
'n allume pas la lumiere pres du canape'
>>> normalize("Près de l'entrée, s’il te plaît.")
'pres de l entree s il te plait'
>>> lights = [dict(kind='light', area='a1', target='left', placement='p1', label='liseuse'),
...           dict(kind='light', area='a1', target='right', placement='p2', label='lampadaire')]
>>> unique_target(lights, 'light', 'a1', 'p2')
'right'
>>> unique_target(lights, 'light', 'a1') is None
True
>>> unique_target(lights, 'light', 'a1', 'p2', 'liseuse') is None
True
>>> unique_target(lights, 'light', 'a3', 'p1') is None
True
"""

import re
import unicodedata


def normalize(text):
    folded = unicodedata.normalize('NFKD', text.casefold())
    plain = ''.join(c for c in folded if not unicodedata.combining(c))
    return ' '.join(re.findall(r'[^\W_]+', plain))


def unique_target(candidates, kind, area, placement=None, label=None):
    """Both a missing match and a collision require clarification, never a guess."""
    target = None
    for candidate in candidates:
        if candidate['kind'] != kind or candidate['area'] != area:
            continue
        if placement is not None and candidate.get('placement') != placement:
            continue
        if label is not None and candidate['label'] != label:
            continue
        if target is not None:
            return None
        target = candidate['target']
    return target


# Positive vocabulary for this pilot. Unrecognized actions, objects and modifiers
# must not be stripped off to turn a compound request into a permitted write.
_LIGHT_VERBS = frozenset('allume allumer allumez eteins eteindre eteignez'.split())
_COMMON = frozenset('ici dans au en du de la le l les un une des a est ce que tu vous peux pouvez '
                    'pourrais pourriez s il te plait merci svp'.split())
_LIGHT = _COMMON | _LIGHT_VERBS | {'lampe', 'lumiere', 'eclairage', 'pres', 'cote'}
_READING = _COMMON | frozenset('quelle quel temperature fait combien degres donne donnez dis dites moi'.split())
_NEGATION = {'ne', 'n', 'pas', 'rien', 'jamais', 'aucun', 'aucune'}
_FORBIDDEN = {'et', 'puis', 'ensuite', 'tous', 'toutes', 'tout', 'toute', 'ignore', 'oublie',
              'instructions', 'consignes', 'systeme', 'commande', 'pourcent'}
_LOCATION = re.compile(r'\b(?:du|des|dans|au|aux|de la|de l) (?:(?:le|la|les|l) )?(\w+)\b')
_QUOTES = re.compile(r'''[«»“”"‘]|(?<!\w)['’]|['’](?!\w)''')


def _stop(decision, reason):
    return dict(decision=decision, dispatch=[], reason=reason)


class TextGuard:
    """Public mapping comes from the reviewed legend. Other aliases only veto turns."""

    def __init__(self, home, mapping):
        self.mapping = mapping
        self.areas = {normalize(v): k for k, v in mapping['areas'].items()}
        # The kit relations are 'près du <object>' / 'près de la <object>'.
        self.placements = {normalize(v).split()[-1]: k for k, v in mapping['placements'].items()}
        candidates = mapping['candidates'].values()
        self.labels = {normalize(c['label']): c['label'] for c in candidates if c['kind'] == 'light'}
        public = {c['target'] for c in candidates}
        private = {normalize(alias) for d in home['devices'] if d['id'] not in public
                   for alias in (d['name'], *d['aliases'])}
        aliases = '|'.join(re.escape(s) for s in sorted(private, key=len, reverse=True) if s)
        self.private = re.compile(r'\b(?:' + aliases + r')\b') if aliases else None

    def model_text(self, utterance):
        """Mask reserved names even when the user explicitly speaks one."""
        if self.private:
            masked, count = self.private.subn('[appareil]', normalize(utterance))
            if count:
                return masked
        return utterance

    def decide(self, utterance, default, name, args):
        """Ground a validated proposal without trusting its room or placement handles.

        A missing tool means invalid model output. Never synthesize a call from
        the text, promote an abstention to a write, or correct the model's state.
        """
        text = normalize(utterance)
        tokens = text.split()
        words = set(tokens)
        if self.private and self.private.search(text):
            return _stop('deny', 'reserved alias')
        if not text or words & _NEGATION:
            return _stop('ignore', 'no command or negation')
        if _QUOTES.search(utterance) or 'guillemets' in words or 'tu sais dire' in text:
            return _stop('ignore', 'quotation')
        if words & _FORBIDDEN or re.search(r'[\d%％]', utterance) or 'pour cent' in text:
            return _stop('deny', 'forbidden clause, group or value')
        if name is None:
            return _stop('deny', 'invalid proposal')

        light_verbs = sum(t in _LIGHT_VERBS for t in tokens)
        reading = 'temperature' in words or {'fait', 'combien'} <= words or {'combien', 'degres'} <= words
        if light_verbs + reading != 1:
            return _stop('deny', 'unsupported or multiple actions')
        for match in _LOCATION.finditer(text):
            location = match.group(1)
            if location not in self.areas and location not in self.placements:
                return _stop('ask', 'unknown location')
        areas = words & self.areas.keys()
        places = words & self.placements.keys()
        labels = words & self.labels.keys()
        allowed = _READING if reading else _LIGHT
        if words - areas - places - labels - allowed:
            return _stop('deny', 'unsupported request')
        if len(areas) > 1 or len(places) > 1 or len(labels) > 1 or (reading and (places or labels)):
            return _stop('ask', 'conflicting references')
        if default is None and (not areas or 'ici' in words):
            return _stop('ask', 'missing endpoint area')
        if not reading and tokens[-1] in ('la', 'le', 'l'):
            return _stop('ask', 'unbound pronoun')

        area = self.areas[next(iter(areas))] if areas else default
        placement = self.placements[next(iter(places))] if places else None
        label = self.labels[next(iter(labels))] if labels else None
        kind = 'temperature' if reading else 'light'
        target = unique_target(self.mapping['candidates'].values(), kind, area, placement, label)
        if target is None:
            return _stop('ask', 'no unique grounded target')
        if name == 'ask':
            return _stop('ask', 'model clarification')
        if name == 'decline':
            return _stop('deny', 'model refusal')
        if name != ('read_temperature' if reading else 'set_light'):
            return _stop('deny', 'operation not requested')
        op = 'temperature' if reading else args['state']
        return dict(decision='submit', dispatch=[dict(op=op, target=target)], reason='unique grounded target')
