import jadx.api.ICodeInfo;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.impl.NoOpCodeCache;
import jadx.api.metadata.ICodeAnnotation;
import jadx.api.metadata.ICodeNodeRef;
import jadx.api.metadata.annotations.NodeDeclareRef;
import jadx.api.metadata.annotations.NodeEnd;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.FieldNode;
import jadx.core.dex.nodes.MethodNode;
import java.io.BufferedWriter;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * SAT의 DEX 추출 보조 프로그램.
 *
 * jadx API로 디컴파일하면서, 클래스마다 메서드의 원래 식별자와 산출물에서의 줄 범위를 함께 내보낸다.
 * jadx 명령줄 프로그램은 이 정보를 내주지 않는다.
 *
 * 사용법:
 *   JadxExport export <outDir> <indexFile> <threads> <stripPrefix> <dex>...
 *   JadxExport smali  <outDir> <classListFile> <indexFile> <dex>...
 *
 * 파일 이름은 대소문자를 구분하지 않는 파일 시스템에서도 겹치지 않게 배정한다.
 * 난독화된 앱에는 a.B와 a.b처럼 대소문자만 다른 클래스가 흔하다.
 *
 * stripPrefix는 산출물과 색인에서 지울 절대 경로 앞부분이다. 산출물에 이 기기의 경로가 남지 않게 한다.
 */
public class JadxExport {

    public static void main(String[] a) throws Exception {
        if (a.length >= 6 && a[0].equals("export")) {
            export(new File(a[1]), new File(a[2]), Integer.parseInt(a[3]), a[4], rest(a, 5));
        } else if (a.length >= 5 && a[0].equals("smali")) {
            smali(new File(a[1]), new File(a[2]), new File(a[3]), rest(a, 4));
        } else {
            System.err.println("usage: JadxExport export <outDir> <indexFile> <threads> <stripPrefix> <dex>...");
            System.err.println("       JadxExport smali <outDir> <classListFile> <indexFile> <dex>...");
            System.exit(2);
        }
    }

    static List<File> rest(String[] a, int from) {
        List<File> files = new ArrayList<>();
        for (int i = from; i < a.length; i++) {
            files.add(new File(a[i]));
        }
        return files;
    }

    static JadxDecompiler open(List<File> inputs, File outDir) {
        JadxArgs args = new JadxArgs();
        args.getInputFiles().addAll(inputs);
        args.setOutDir(outDir);
        // 클래스 하나가 파일 하나, 메서드 하나가 선언 한 곳이 되게 하는 조합이다.
        args.setInlineAnonymousClasses(false);
        args.setMoveInnerClasses(false);
        args.setInlineMethods(false);
        args.setSkipResources(true);
        args.setDeobfuscationOn(false);
        // 디컴파일한 코드는 바로 파일로 쓰므로 메모리에 쌓아 두지 않는다. 기본값은 모든 클래스의 코드와
        // 위치 정보를 쥐고 있어, 클래스가 수만 개인 앱에서는 힙이 차서 가비지 수집만 하다 멈춘다.
        args.setCodeCache(NoOpCodeCache.INSTANCE);
        JadxDecompiler jadx = new JadxDecompiler(args);
        jadx.load();
        return jadx;
    }

    static List<JavaClass> sortedClasses(JadxDecompiler jadx) {
        List<JavaClass> classes = new ArrayList<>(jadx.getClasses());
        classes.sort(Comparator.comparing(JavaClass::getRawName));
        return classes;
    }

    /**
     * 클래스 이름을 파일 경로로 바꾼다. 경로의 각 마디가 같은 폴더 안에서 대소문자를 무시해도
     * 겹치지 않게 한다. 겹치면 뒤에 ~2, ~3을 붙인다. 정렬된 순서로 부르면 결과가 항상 같다.
     */
    static class PathAllocator {
        private final Map<String, String> assigned = new HashMap<>();
        private final Set<String> used = new HashSet<>();

        String allocate(String rawName, String ext) {
            String[] parts = rawName.split("\\.");
            StringBuilder actual = new StringBuilder();
            for (int i = 0; i < parts.length; i++) {
                boolean last = i == parts.length - 1;
                String parentKey = actual.toString().toLowerCase(Locale.ROOT);
                String exactKey = parentKey + "\u0000" + parts[i] + (last ? "\u0000f" : "\u0000d");
                String name = last ? null : assigned.get(exactKey);
                if (name == null) {
                    String suffix = last ? ext : "";
                    name = parts[i] + suffix;
                    int n = 1;
                    while (!used.add(parentKey + "/" + name.toLowerCase(Locale.ROOT))) {
                        n++;
                        name = parts[i] + "~" + n + suffix;
                    }
                    if (!last) {
                        assigned.put(exactKey, name);
                    }
                }
                if (actual.length() > 0) {
                    actual.append('/');
                }
                actual.append(name);
            }
            return actual.toString();
        }
    }

    static Map<String, String> allocatePaths(List<JavaClass> sorted, String ext) {
        PathAllocator allocator = new PathAllocator();
        Map<String, String> paths = new HashMap<>();
        for (JavaClass cls : sorted) {
            paths.put(cls.getRawName(), allocator.allocate(cls.getRawName(), ext));
        }
        return paths;
    }

    // ------------------------------------------------------------ export

    static void export(File outDir, File indexFile, int threads, String strip, List<File> inputs)
            throws Exception {
        try (JadxDecompiler jadx = open(inputs, outDir)) {
            List<JavaClass> classes = sortedClasses(jadx);
            Map<String, String> paths = allocatePaths(classes, ".java");
            ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, threads));
            List<Future<String>> results = new ArrayList<>();
            for (JavaClass cls : classes) {
                String rel = paths.get(cls.getRawName());
                results.add(pool.submit(() -> exportClass(cls, outDir, strip, rel)));
            }
            int failed = 0;
            try (BufferedWriter out = Files.newBufferedWriter(indexFile.toPath(), StandardCharsets.UTF_8)) {
                for (int i = 0; i < results.size(); i++) {
                    String line;
                    try {
                        line = results.get(i).get();
                    } catch (Exception e) {
                        failed++;
                        line = "{\"class\":" + q(classes.get(i).getRawName()) + ",\"error\":"
                                + q(String.valueOf(e.getCause() == null ? e : e.getCause())) + "}";
                    }
                    out.write(line);
                    out.write('\n');
                }
            }
            pool.shutdown();
            System.out.println("classes=" + classes.size() + " failed=" + failed);
        }
    }

    static String exportClass(JavaClass cls, File outDir, String strip, String rel) throws Exception {
        ICodeInfo info = cls.getCodeInfo();
        String raw = info.getCodeStr();
        // 경로를 지워도 줄 수는 그대로이다. 줄 번호는 지우기 전의 위치로 계산한다.
        String code = strip.isEmpty() ? raw : raw.replace(strip, "");
        File file = new File(outDir, rel);
        file.getParentFile().mkdirs();
        Files.write(file.toPath(), code.getBytes(StandardCharsets.UTF_8));

        int[] lineStarts = lineStarts(raw);
        StringBuilder members = new StringBuilder();
        Map<Integer, ICodeAnnotation> map = new TreeMap<>(info.getCodeMetadata().getAsMap());
        ArrayDeque<String[]> stack = new ArrayDeque<>();
        Map<String, String> usedBy = new HashMap<>();
        for (Map.Entry<Integer, ICodeAnnotation> e : map.entrySet()) {
            ICodeAnnotation ann = e.getValue();
            int line = lineOf(lineStarts, e.getKey());
            if (ann instanceof NodeDeclareRef) {
                ICodeNodeRef node = ((NodeDeclareRef) ann).getNode();
                if (node instanceof MethodNode) {
                    MethodNode m = (MethodNode) node;
                    String id = m.getMethodInfo().getRawFullId();
                    StringBuilder callers = new StringBuilder();
                    for (MethodNode caller : m.getUseIn()) {
                        add(callers, q(caller.getMethodInfo().getRawFullId()));
                    }
                    usedBy.put(id, callers.toString());
                    if (m.isNoCode()) {
                        add(members, "{\"t\":\"m\",\"id\":" + q(id) + ",\"def\":" + line + ",\"end\":" + line
                                + ",\"nocode\":true,\"used_by\":[" + callers + "]}");
                    } else {
                        stack.push(new String[] {"m", id, String.valueOf(line)});
                    }
                } else if (node instanceof ClassNode) {
                    stack.push(new String[] {"c", ((ClassNode) node).getRawName(), String.valueOf(line)});
                } else if (node instanceof FieldNode) {
                    add(members, "{\"t\":\"f\",\"id\":" + q(((FieldNode) node).getFieldInfo().getRawFullId())
                            + ",\"line\":" + line + "}");
                }
            } else if (ann instanceof NodeEnd) {
                if (!stack.isEmpty()) {
                    String[] open = stack.pop();
                    String extra = open[0].equals("m") ? ",\"used_by\":[" + usedBy.getOrDefault(open[1], "") + "]" : "";
                    add(members, "{\"t\":" + q(open[0]) + ",\"id\":" + q(open[1]) + ",\"def\":" + open[2]
                            + ",\"end\":" + line + extra + "}");
                }
            }
        }
        String input = cls.getClassNode().getInputFileName();
        if (input != null && !strip.isEmpty()) {
            input = input.replace(strip, "");
        }
        return "{\"class\":" + q(cls.getRawName()) + ",\"file\":" + q(rel) + ",\"input\":" + q(input)
                + ",\"lines\":" + lineStarts.length + ",\"unclosed\":" + stack.size() + ",\"members\":["
                + members + "]}";
    }

    static void add(StringBuilder sb, String item) {
        if (sb.length() > 0) {
            sb.append(',');
        }
        sb.append(item);
    }

    static int[] lineStarts(String code) {
        List<Integer> starts = new ArrayList<>();
        starts.add(0);
        for (int i = 0; i < code.length(); i++) {
            if (code.charAt(i) == '\n' && i + 1 < code.length()) {
                starts.add(i + 1);
            }
        }
        int[] result = new int[starts.size()];
        for (int i = 0; i < result.length; i++) {
            result[i] = starts.get(i);
        }
        return result;
    }

    static int lineOf(int[] lineStarts, int pos) {
        int lo = 0;
        int hi = lineStarts.length - 1;
        while (lo < hi) {
            int mid = (lo + hi + 1) >>> 1;
            if (lineStarts[mid] <= pos) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        return lo + 1;
    }

    // ------------------------------------------------------------ smali

    static void smali(File outDir, File classList, File indexFile, List<File> inputs) throws Exception {
        Set<String> wanted = new HashSet<>(Files.readAllLines(classList.toPath(), StandardCharsets.UTF_8));
        try (JadxDecompiler jadx = open(inputs, outDir);
                BufferedWriter out = Files.newBufferedWriter(indexFile.toPath(), StandardCharsets.UTF_8)) {
            List<JavaClass> classes = sortedClasses(jadx);
            // 전체 클래스로 이름을 배정해, 같은 클래스의 .java와 .smali가 같은 자리에 오게 한다.
            Map<String, String> paths = allocatePaths(classes, ".smali");
            int written = 0;
            for (JavaClass cls : classes) {
                if (!wanted.contains(cls.getRawName())) {
                    continue;
                }
                String rel = paths.get(cls.getRawName());
                File file = new File(outDir, rel);
                file.getParentFile().mkdirs();
                Files.write(file.toPath(), cls.getSmali().getBytes(StandardCharsets.UTF_8));
                out.write("{\"class\":" + q(cls.getRawName()) + ",\"file\":" + q(rel) + "}\n");
                written++;
            }
            System.out.println("smali=" + written);
        }
    }

    // ------------------------------------------------------------ JSON

    static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.append('"').toString();
    }
}
