"""Image-only, offline CPU inference for an Apache-licensed pretrained detector."""
import hashlib
import io
from functools import lru_cache
from pathlib import Path

MODEL = Path(__file__).parent / 'models' / 'ai_image_detector_v12.npz'
MODEL_SHA256 = 'ea7cae972b4bd300653692a9a2ace5a88e6bd896a473c2424bf70cfdf2d53a77'
MODEL_NAME = 'wiltodelta/raiw-source-classify'


@lru_cache(maxsize=1)
def _classifier():
    from raiw_source_classify import SourceClassifier

    if not MODEL.is_file():
        raise RuntimeError('Verified image detector weights are unavailable')
    with MODEL.open('rb') as weights:
        if hashlib.file_digest(weights, 'sha256').hexdigest() != MODEL_SHA256:
            raise RuntimeError('Image detector weight checksum mismatch')
    return SourceClassifier(weights_path=MODEL)


def detect_image_generation(image_bytes):
    """Return the model's own synthetic decision, never a fraud score or provenance proof."""
    try:
        from PIL import Image

        with Image.open(io.BytesIO(image_bytes)) as source:
            result = _classifier().classify(source.convert('RGB'))
        if result.reason == 'feature_unavailable':
            raise RuntimeError('Image features unavailable')
        return {'status': 'AI-generation signal detected' if result.synthetic_detected else 'No AI-generation signal',
                'model': MODEL_NAME, 'model_output': round(float(result.synthetic_probability), 4),
                'threshold': 'Model-defined',
                'limitations': 'Model output is not a fraud probability or proof of origin. Generated images can be missed and real images can be flagged.'}
    except Exception:
        return {'status': 'Unavailable', 'model': MODEL_NAME,
                'limitations': 'The local image detector could not run; authenticity remains inconclusive.'}
