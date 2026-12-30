# OFFDAY

매일 하나의 미션과 안전한 커뮤니티를 함께하는 웹 앱입니다.

## Render 배포

1. https://render.com 에서 **New → Web Service** 를 선택하고 이 저장소를 연결합니다.
2. 아래 값을 입력합니다.

- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `gunicorn app:app`

3. 배포가 끝나면 발급된 주소로 바로 접속할 수 있습니다.

## 로컬 실행

```bash
pip install -r requirements.txt
python app.py
```
