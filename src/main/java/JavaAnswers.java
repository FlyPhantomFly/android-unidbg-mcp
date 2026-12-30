import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmField;
import com.github.unidbg.linux.android.dvm.DvmMethod;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.Jni;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Fixed answers to Java methods and fields that the native code reaches through JNI and that unidbg's AbstractJni does not
 * implement, such as Context.getPackageName. Calls without an answer still fail, with the signature, as before: they are
 * listed, so that the user can supply the device's value. Nothing is answered with a made-up default.
 */
final class JavaAnswers {

    /** Kept across reset_emulator and load_library: they describe the app, not one emulator. */
    private final Map<String, Answer> answers = new LinkedHashMap<>();
    /** Signatures that had no answer since the current emulator started, with how often and the last first argument. */
    private Map<String, Miss> misses = new LinkedHashMap<>();
    /** Those of the newest emulator, which {@link #keepMisses} makes current once its library has loaded. */
    private Map<String, Miss> loading = misses;

    private static final int MAX_MISSES = 200;

    private static final class Miss {
        int count;
        String firstArg;
    }

    private static final class Answer {
        final String signature, firstArg, text;
        final char type;
        final Object value;
        int uses;

        Answer(String signature, String firstArg, String text, char type, Object value) {
            this.signature = signature;
            this.firstArg = firstArg;
            this.text = text;
            this.type = type;
            this.value = value;
        }
    }

    /** "new", or "new:the/Class": an object of that class, without a value. */
    private static final class NewObject {
        final String className; // null: the declared class

        NewObject(String className) {
            this.className = className;
        }
    }

    private static final Object NULL = new Object(), VOID = new Object();

    /** The JNI for a new VM: the user's answers first, then AbstractJni. */
    synchronized Jni jni() {
        Map<String, Miss> own = new LinkedHashMap<>();
        loading = own;
        Jni delegate = new AbstractJni() {};
        InvocationHandler handler = (proxy, method, args) -> invoke(delegate, own, method, args);
        return (Jni) Proxy.newProxyInstance(JavaAnswers.class.getClassLoader(), new Class<?>[]{Jni.class}, handler);
    }

    /** The emulator of the last {@link #jni} replaces the old one: list its misses from now on. */
    synchronized void keepMisses() {
        misses = loading;
    }

    private static boolean answerable(String name) {
        return name.startsWith("call") || name.startsWith("get") || name.startsWith("set") || name.startsWith("newObject") || "allocObject".equals(name);
    }

    private Object invoke(Jni delegate, Map<String, Miss> own, Method method, Object[] args) throws Throwable {
        String signature = null;
        VarArg varArg = null;
        if (args != null && args.length >= 3 && args[0] instanceof BaseVM && answerable(method.getName())) {
            Object member = args[2];
            if (member instanceof String) {
                signature = (String) member;
            } else if (member instanceof DvmMethod) {
                signature = ((DvmMethod) member).getSignature();
            } else if (member instanceof DvmField) {
                signature = ((DvmField) member).getSignature();
            }
            if (args.length > 3 && args[3] instanceof VarArg) {
                varArg = (VarArg) args[3];
            }
        }
        if (signature != null) {
            Object answered = answer(signature, varArg, (BaseVM) args[0], args[1], method);
            if (answered != null) {
                return answered == VOID ? null : answered == NULL ? null : answered;
            }
        }
        try {
            return method.invoke(delegate, args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (signature != null && cause instanceof UnsupportedOperationException) {
                missed(own, signature, varArg);
            }
            throw cause;
        }
    }

    private synchronized Object answer(String signature, VarArg varArg, BaseVM vm, Object receiver, Method method) {
        Answer answer = null;
        if (varArg != null && hasArguments(signature)) {
            answer = answers.get(key(signature, firstArg(signature, varArg)));
        }
        if (answer == null) {
            answer = answers.get(key(signature, null));
        }
        if (answer == null) {
            return null;
        }
        answer.uses++;
        Class<?> returns = method.getReturnType();
        if (returns == void.class) {
            return VOID;
        }
        Object value = answer.value;
        if (returns == boolean.class) {
            return value;
        }
        if (returns.isPrimitive()) {
            return primitive(returns, (Number) value);
        }
        if (value == NULL) {
            return NULL;
        }
        if (value instanceof String) {
            return new StringObject(vm, (String) value);
        }
        if (value instanceof byte[]) {
            return new ByteArray(vm, ((byte[]) value).clone());
        }
        NewObject object = (NewObject) value;
        String name = method.getName();
        if (object.className == null && (name.startsWith("newObject") || "allocObject".equals(name))) {
            return ((DvmClass) receiver).newObject(null);
        }
        String className = object.className != null ? object.className : declaredClass(signature);
        return vm.resolveClass(className).newObject(null);
    }

    private static Object primitive(Class<?> type, Number value) {
        if (type == int.class) return value.intValue();
        if (type == long.class) return value.longValue();
        if (type == short.class) return value.shortValue();
        if (type == byte.class) return value.byteValue();
        if (type == char.class) return (char) value.intValue();
        if (type == float.class) return value.floatValue();
        if (type == double.class) return value.doubleValue();
        throw new IllegalStateException(type.toString());
    }

    private synchronized void missed(Map<String, Miss> misses, String signature, VarArg varArg) {
        Miss miss = misses.get(signature);
        if (miss == null) {
            if (misses.size() >= MAX_MISSES) {
                return;
            }
            miss = new Miss();
            misses.put(signature, miss);
        }
        miss.count++;
        if (varArg != null && hasArguments(signature)) {
            try {
                miss.firstArg = firstArg(signature, varArg);
            } catch (RuntimeException ignored) { // an argument that cannot be read: leave it out
            }
        }
    }

    private static String key(String signature, String firstArg) {
        return firstArg == null ? signature : signature + '\0' + firstArg;
    }

    private static boolean isMethod(String signature) {
        return signature.indexOf('(') > 0;
    }

    private static boolean hasArguments(String signature) {
        int open = signature.indexOf('(');
        return open > 0 && open + 1 < signature.length() && signature.charAt(open + 1) != ')';
    }

    /** The first argument as text: a number, true or false, the text of a String, the hex of a byte[], or null. */
    private static String firstArg(String signature, VarArg varArg) {
        char type = signature.charAt(signature.indexOf('(') + 1);
        switch (type) {
            case 'Z': return varArg.getIntArg(0) != 0 ? "true" : "false";
            case 'B': case 'C': case 'S': case 'I': return Integer.toString(varArg.getIntArg(0));
            case 'J': return Long.toString(varArg.getLongArg(0));
            case 'F': return Float.toString(varArg.getFloatArg(0));
            case 'D': return Double.toString(varArg.getDoubleArg(0));
            default:
                DvmObject<?> object = varArg.getObjectArg(0);
                Object value = object == null ? null : object.getValue();
                if (value == null) {
                    return "null";
                }
                return value instanceof byte[] ? Hex.encodeHexString((byte[]) value) : value.toString();
        }
    }

    /** The type the method returns or the field holds, as in the signature. */
    private static String valueType(String signature) {
        return isMethod(signature) ? signature.substring(signature.lastIndexOf(')') + 1) : signature.substring(signature.lastIndexOf(':') + 1);
    }

    private static String declaredClass(String signature) {
        String type = valueType(signature);
        return type.startsWith("L") ? type.substring(1, type.length() - 1) : type;
    }

    /** Checks the form of a signature: class->method(arguments)return or class->field:type. */
    static String checkSignature(String signature) {
        String s = signature.trim();
        int arrow = s.indexOf("->");
        if (arrow <= 0 || s.indexOf('.') >= 0 && s.indexOf('.') < arrow) {
            throw new IllegalArgumentException("a signature looks like android/content/Context->getPackageName()Ljava/lang/String; " +
                    "or com/example/Config->DEBUG:Z, with slashes in class names, as call_function errors show it");
        }
        String rest = s.substring(arrow + 2);
        int open = rest.indexOf('('), close = rest.lastIndexOf(')'), colon = rest.lastIndexOf(':');
        String type;
        if (open > 0) {
            if (close < open || close == rest.length() - 1) {
                throw new IllegalArgumentException("a method signature ends with its return type, such as ()V or (I)Ljava/lang/String;");
            }
            type = rest.substring(close + 1);
        } else if (colon > 0 && colon < rest.length() - 1) {
            type = rest.substring(colon + 1);
        } else {
            throw new IllegalArgumentException("give the method's arguments and return type, such as getPackageName()Ljava/lang/String;, or a field's type after a colon, such as DEBUG:Z");
        }
        if (!type.matches("V|[ZBCSIJFD]|L[^;]+;|\\[+([ZBCSIJFD]|L[^;]+;)")) {
            throw new IllegalArgumentException("'" + type + "' is not a JNI type: V, Z, B, C, S, I, J, F, D, Lsome/Class; or [ before one");
        }
        if ("V".equals(type) && open < 0) {
            throw new IllegalArgumentException("a field cannot be of type V");
        }
        return s;
    }

    /** Parses the value for the type of the signature. */
    private static Object parse(String signature, String text) {
        boolean constructor = signature.contains("-><init>(");
        String type = valueType(signature);
        char kind = type.charAt(0);
        String t = text.trim();
        if (constructor) {
            if (!"new".equals(t)) {
                throw new IllegalArgumentException("a constructor's answer is 'new': an object of the class, without a value");
            }
            return new NewObject(null);
        }
        try {
            switch (kind) {
                case 'V':
                    if (!"void".equals(t)) {
                        throw new IllegalArgumentException("a method that returns nothing takes 'void': the call does nothing and returns");
                    }
                    return VOID;
                case 'Z':
                    if ("true".equals(t)) return true;
                    if ("false".equals(t)) return false;
                    throw new IllegalArgumentException("a boolean is true or false");
                case 'B': case 'C': case 'S': case 'I': case 'J': {
                    long value = t.startsWith("0x") || t.startsWith("-0x") ? Long.parseLong(t.replace("0x", ""), 16) : Long.parseLong(t);
                    long min = kind == 'J' ? Long.MIN_VALUE : kind == 'I' ? Integer.MIN_VALUE : kind == 'S' ? Short.MIN_VALUE : kind == 'B' ? Byte.MIN_VALUE : 0;
                    long max = kind == 'J' ? Long.MAX_VALUE : kind == 'I' ? 0xffffffffL : kind == 'S' ? 0xffff : kind == 'B' ? 0xff : 0xffff;
                    if (value < min || value > max) {
                        throw new IllegalArgumentException(t + " does not fit in type " + kind);
                    }
                    return value;
                }
                case 'F': case 'D':
                    return Double.parseDouble(t);
                default:
                    break;
            }
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("'" + t + "' is not a number: give decimal, or hex with 0x");
        }
        if ("null".equals(t)) {
            return NULL;
        }
        if (t.startsWith("js:")) {
            return text.substring(text.indexOf("js:") + 3);
        }
        if (t.startsWith("jb:")) {
            try {
                return Hex.decodeHex(t.substring(3).toCharArray());
            } catch (DecoderException e) {
                throw new IllegalArgumentException("jb: takes hex bytes, such as jb:48656c6c6f");
            }
        }
        if ("new".equals(t)) {
            if (kind == '[') {
                throw new IllegalArgumentException("'new' makes an object of a class, not an array: use jb: for a byte[]");
            }
            return new NewObject(null);
        }
        if (t.startsWith("new:")) {
            return new NewObject(checkClass(t.substring(4)));
        }
        if ("Ljava/lang/String;".equals(type) || "Ljava/lang/CharSequence;".equals(type)) {
            return text; // plain text for a String: "null" itself needs js:null
        }
        throw new IllegalArgumentException("for type " + type + " give null, new (an object of that class), new:some/Class, js:text or jb:hex");
    }

    private static String checkClass(String name) {
        if (name.isEmpty() || name.contains(".") || name.contains(";")) {
            throw new IllegalArgumentException("a class name has slashes, such as android/content/Context");
        }
        return name;
    }

    /** @return what the tool replies */
    synchronized String set(String signatureText, String valueText, String firstArg) {
        String signature = checkSignature(signatureText);
        if (firstArg != null && !hasArguments(signature)) {
            throw new IllegalArgumentException("first_arg is for a method that takes arguments");
        }
        Object value = parse(signature, valueText);
        char type = valueType(signature).charAt(0);
        Answer answer = new Answer(signature, firstArg, valueText, type, value);
        Answer old = answers.put(key(signature, firstArg), answer);
        return (old == null ? "Answer set: " : "Answer replaced (was " + old.text + "): ") + describe(answer) +
                "\nIt applies from the next call, also after reset_emulator and load_library. JNI_OnLoad already ran: reset_emulator runs it again with this answer.\n";
    }

    synchronized String remove(String signatureText, String firstArg) {
        if ("all".equals(signatureText.trim())) {
            int count = answers.size();
            answers.clear();
            return "Removed all " + count + " answer(s).\n";
        }
        String signature = signatureText.trim();
        Answer old = answers.remove(key(signature, firstArg));
        return old == null ? null : "Removed: " + describe(old) + '\n';
    }

    private static String describe(Answer answer) {
        return answer.signature + (answer.firstArg == null ? "" : " when the first argument is " + answer.firstArg) + " -> " + answer.text;
    }

    synchronized String list() {
        StringBuilder sb = new StringBuilder();
        if (misses.isEmpty()) {
            sb.append("No Java call went unanswered since this emulator started.\n");
        } else {
            sb.append(misses.size()).append(" Java method(s) or field(s) without an answer since this emulator started (each failed the call):\n");
            for (Map.Entry<String, Miss> entry : misses.entrySet()) {
                Miss miss = entry.getValue();
                sb.append("  ").append(entry.getKey()).append("  x").append(miss.count);
                if (miss.firstArg != null) {
                    sb.append("  last first argument: ").append(miss.firstArg.length() > 200 ? miss.firstArg.substring(0, 200) + "..." : miss.firstArg);
                }
                sb.append('\n');
            }
            if (misses.size() >= MAX_MISSES) {
                sb.append("  (the list is full; later ones are not counted)\n");
            }
            sb.append("Supply the device's value with set_java_answer. Do not invent one: a plausible value that is not the device's changes the result silently.\n");
        }
        if (answers.isEmpty()) {
            sb.append("No answers set.\n");
        } else {
            sb.append(answers.size()).append(" answer(s):\n");
            for (Answer answer : answers.values()) {
                sb.append("  ").append(describe(answer)).append("  used ").append(answer.uses).append(answer.uses == 1 ? " time\n" : " times\n");
            }
        }
        return sb.toString();
    }

    synchronized String hint(String failure) {
        if (failure == null) {
            return null;
        }
        Set<String> signatures = new LinkedHashSet<>(loading.keySet());
        signatures.addAll(misses.keySet());
        for (String signature : signatures) {
            if (failure.contains(signature)) {
                return "The Java " + (isMethod(signature) ? "method " : "field ") + signature + " has no answer: set_java_answer can supply the device's value.";
            }
        }
        return null;
    }

    static String typeHelp() {
        return "value by type: void (V, the call does nothing), true/false (Z), a number in decimal or 0x hex (B C S I J F D), " +
                "text (String; js:text for any object type), null, jb:hex (byte[]), new (an object of the declared class, or of the class for a constructor <init>), " +
                "new:some/Class (an object of that class)";
    }
}
