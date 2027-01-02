import android from "./src/android-release.json";

export const downloadHtml = {
  name: "aixnn-download-html",
  transformIndexHtml(html: string) {
    return html.replace("%ANDROID_APK%", android.url).replace("%ANDROID_VERSION%", android.version);
  },
};
