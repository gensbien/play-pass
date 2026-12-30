# 플레이 패스

학교 운동장 이용 현황, 예약, 공지를 함께 보고 관리하는 웹앱입니다.

- `index.html`: 화면 (GitHub Pages로 배포)
- `db/schema.sql`: Supabase 데이터베이스 구조와 권한
- 복도 모니터용 현황판: 주소 끝에 `#kiosk`를 붙여 엽니다.

`index.html`에 있는 `sb_publishable_` 키는 공개용 키입니다. 권한은 데이터베이스 함수에서 확인합니다.

## 양심톡톡 (양심 우산)

- `umbrella/index.html`: 우산 대여·반납 화면
- `db/umbrella.sql`: 우산 앱 데이터베이스 구조와 권한

## 우산 대여 (두 번째 제안서로 만든 앱)

- `umbrella2/index.html`: 화면
- `db/umbrella2.sql`: 데이터베이스 구조 (`umbrella.sql`을 먼저 적용해야 함)
