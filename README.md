# Gjyshja Mëson

A small, offline Android app that teaches Grandma everyday English from Albanian.

**Install:** copy [`dist/GjyshjaMeson.apk`](dist/GjyshjaMeson.apk) to the phone, open it, and allow
installing from this source when Android asks. Works on Android 4.0 and newer.

## How it works
1. She taps a picture to choose one of 19 topics (170 words and phrases to begin with).
2. Each card shows a picture, the Albanian word, the English word and how to say it in Albanian
   spelling. It speaks by itself; **Dëgjo** repeats it and **Ngadalë** says it slowly.
3. After the last card she hears a word and taps the right picture. Mistakes cost nothing.
4. A finished topic gets a star. Unfinished topics reopen at the same card.

No account or adverts. It works without internet.

## New lessons without updating the app
The lessons live in [gjmeson](https://github.com/albanosali/gjmeson). When the app is opened it looks
there in the background and downloads only what is new. New lessons replace the old ones only when
every file has arrived undamaged; otherwise she keeps what she has and the app tries again later.
Lessons never change in the middle of a lesson.

`app/src/main/assets` is a copy of the published lessons, for first use without internet. Refresh it
with `tools/bundle_content.sh ../gjmeson` before building a new app version.

## Building
`./gradlew testReleaseUnitTest assembleRelease` (JDK 17+ and Android SDK 35).

Release signing reads an uncommitted `keystore.properties` (`storeFile`, `storePassword`, `keyAlias`,
`keyPassword`); without it the debug key is used. Updates install over the old app only when signed
with the same key.

## Credits
- Pictures: Microsoft Fluent Emoji (MIT), via `@lobehub/fluent-emoji-3d`
- English voice: Piper `en_US-kristin-medium` (public domain recordings)
- Albanian voice: Piper `sq_AL-edon-medium` (CC0 recordings)
