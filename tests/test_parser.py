"""Tests for pyshieldcheck.parser."""

import unittest

from pyshieldcheck.parser import parse_source, ASTNode


class TestParseSource(unittest.TestCase):
    def test_empty_module(self):
        root = parse_source("")
        self.assertIsInstance(root, ASTNode)
        self.assertEqual(root.kind, "module")

    def test_function_detected(self):
        root = parse_source("def foo(): pass")
        funcs = [n for n in root.walk() if n.kind == "function"]
        self.assertEqual(len(funcs), 1)
        self.assertEqual(funcs[0].name, "foo")

    def test_class_detected(self):
        root = parse_source("class Bar: pass")
        classes = [n for n in root.walk() if n.kind == "class"]
        self.assertEqual(len(classes), 1)
        self.assertEqual(classes[0].name, "Bar")

    def test_location_file(self):
        root = parse_source("x = 1", filename="demo.py")
        self.assertEqual(root.location["file"], "demo.py")

    def test_walk_yields_all_nodes(self):
        root = parse_source("def foo():\n  x = 1")
        nodes = list(root.walk())
        self.assertTrue(len(nodes) > 1)

    def test_to_dict(self):
        root = parse_source("x = 1")
        d = root.to_dict()
        self.assertEqual(d["kind"], "module")
        self.assertIsInstance(d["children"], list)

    def test_syntax_error_raises(self):
        with self.assertRaises(SyntaxError):
            parse_source("def ###")

    def test_constant_node(self):
        root = parse_source('x = "hello"')
        constants = [n for n in root.walk() if n.kind == "constant"]
        self.assertTrue(len(constants) > 0)

    def test_call_node(self):
        root = parse_source("print(1)")
        calls = [n for n in root.walk() if n.kind == "call"]
        self.assertEqual(len(calls), 1)

    def test_function_meta_arg_count(self):
        root = parse_source("def foo(a, b, c): pass")
        funcs = [n for n in root.walk() if n.kind == "function"]
        self.assertEqual(funcs[0].meta["arg_count"], 3)

    def test_class_meta_base_count(self):
        root = parse_source("class Foo(Bar, Baz): pass")
        classes = [n for n in root.walk() if n.kind == "class"]
        self.assertEqual(classes[0].meta["base_count"], 2)

    def test_default_filename(self):
        root = parse_source("x = 1")
        self.assertEqual(root.location["file"], "<stdin>")

    def test_import_name(self):
        root = parse_source("import os")
        imports = [n for n in root.walk() if n.kind == "import"]
        self.assertEqual(len(imports), 1)
        self.assertEqual(imports[0].name, "os")

    def test_keyword_node(self):
        root = parse_source("print(end='\\n')")
        keywords = [n for n in root.walk() if n.kind == "keyword"]
        self.assertEqual(len(keywords), 1)
        self.assertEqual(keywords[0].name, "end")


if __name__ == "__main__":
    unittest.main()
