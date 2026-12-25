import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaAnswersTest {

    private static final String GET_PROPERTY = "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;";

    @Test
    void signatures() {
        assertEquals(GET_PROPERTY, JavaAnswers.checkSignature("  " + GET_PROPERTY + " "));
        JavaAnswers.checkSignature("com/example/Config->DEBUG:Z");
        JavaAnswers.checkSignature("a/B->c([BI[Ljava/lang/String;)[[I");
        JavaAnswers.checkSignature("a/B-><init>(I)V");
        for (String bad : new String[]{"", "getPackageName", "java.lang.System->getProperty()V", "a/B->c", "a/B->c()", "a/B->c(I",
                "a/B->f:", "a/B->f:V", "a/B->c()Q", "a/B->c()Ljava/lang/String", "a/B->c()[", "->c()V"}) {
            assertThrows(IllegalArgumentException.class, () -> JavaAnswers.checkSignature(bad), bad);
        }
    }

    @Test
    void valuesByType() {
        JavaAnswers answers = new JavaAnswers();
        String[][] good = {
                {"a/B->v()V", "void"}, {"a/B->z()Z", "true"}, {"a/B->z()Z", "false"}, {"a/B->b()B", "-128"}, {"a/B->b()B", "0xff"},
                {"a/B->c()C", "65"}, {"a/B->s()S", "0xffff"}, {"a/B->i()I", "-1"}, {"a/B->i()I", "0xffffffff"}, {"a/B->j()J", "-0x10"},
                {"a/B->j()J", "9223372036854775807"}, {"a/B->f()F", "1.5"}, {"a/B->d()D", "-2.25e3"}, {GET_PROPERTY, "UTF-8"},
                {GET_PROPERTY, "null"}, {GET_PROPERTY, "js:null"}, {"a/B->o()Ljava/lang/Object;", "js:text"}, {"a/B->o()[B", "jb:00ff"},
                {"a/B->o()Landroid/content/Context;", "new"}, {"a/B->o()Ljava/lang/Object;", "new:a/C"}, {"a/B-><init>()V", "new"},
                {"a/B->f:I", "7"}, {"a/B->f:Ljava/lang/String;", "text"}};
        for (String[] pair : good) {
            assertTrue(answers.set(pair[0], pair[1], null).startsWith("Answer"), pair[0] + " " + pair[1]);
        }
        String[][] bad = {
                {"a/B->v()V", "0"}, {"a/B->z()Z", "1"}, {"a/B->b()B", "256"}, {"a/B->b()B", "-129"}, {"a/B->c()C", "-1"}, {"a/B->s()S", "65536"},
                {"a/B->i()I", "0x100000000"}, {"a/B->i()I", "abc"}, {"a/B->f()F", "x"}, {"a/B->o()Ljava/lang/Object;", "text"},
                {"a/B->o()[B", "jb:zz"}, {"a/B->o()[I", "new"}, {"a/B-><init>()V", "void"}, {"a/B->o()Ljava/lang/Object;", "new:a.C"}};
        for (String[] pair : bad) {
            assertThrows(IllegalArgumentException.class, () -> answers.set(pair[0], pair[1], null), pair[0] + " " + pair[1]);
        }
    }

    @Test
    void firstArgument() {
        JavaAnswers answers = new JavaAnswers();
        assertThrows(IllegalArgumentException.class, () -> answers.set("a/B->c()I", "1", "x"));
        assertThrows(IllegalArgumentException.class, () -> answers.set("a/B->f:I", "1", "x"));
        assertTrue(answers.set(GET_PROPERTY, "UTF-8", "file.encoding").startsWith("Answer set"));
        assertTrue(answers.set(GET_PROPERTY, "en", null).startsWith("Answer set"), "the general answer is a separate one");
        assertTrue(answers.set(GET_PROPERTY, "UTF-16", "file.encoding").contains("was UTF-8"));
        String list = answers.list();
        assertTrue(list.contains("2 answer(s)"), list);
        assertTrue(list.contains("when the first argument is file.encoding -> UTF-16  used 0 times"), list);
    }

    @Test
    void removing() {
        JavaAnswers answers = new JavaAnswers();
        answers.set(GET_PROPERTY, "UTF-8", "file.encoding");
        answers.set("a/B->c()I", "1", null);
        assertNull(answers.remove(GET_PROPERTY, null), "only with its first argument");
        assertTrue(answers.remove(GET_PROPERTY, "file.encoding").startsWith("Removed"));
        assertNull(answers.remove(GET_PROPERTY, "file.encoding"));
        assertTrue(answers.remove("all", null).contains("all 1"));
        assertTrue(answers.list().contains("No answers set"));
    }

    @Test
    void nothingMissedYet() {
        JavaAnswers answers = new JavaAnswers();
        answers.jni(); // a new emulator
        assertTrue(answers.list().startsWith("No Java call went unanswered"));
        assertNull(answers.hint("java.lang.UnsupportedOperationException: " + GET_PROPERTY));
        assertNull(answers.hint(null));
    }
}
