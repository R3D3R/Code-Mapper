"""WordPress Core comment summaries and runtime-built registration names."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


PLUGIN = """<?php
/* Plugin Name: Ingress probe */
add_action('pre_comment_on_post', 'early_comment');
add_filter('preprocess_comment', 'filter_comment');
add_action('wp_insert_comment', 'inserted_comment');
add_action('comment_post', 'posted_comment');
add_filter('comment_post_redirect', 'redirect_comment');
add_action('wp_ajax_nopriv_' . $action, 'public_ajax');
add_action('wp_ajax_' . $action, 'private_ajax');
add_action('admin_post_nopriv_' . $action, 'public_post');
add_action('wp_ajax_nopriv_fixed_ajax', 'literal_ajax');
add_shortcode('code_' . $tag, 'render_code');
add_shortcode('fixed', 'render_fixed');
function early_comment($post_id) { return $post_id; }
function filter_comment($data) { return $data; }
function inserted_comment($id) { return $id; }
function posted_comment($id) { return $id; }
function redirect_comment($url) { return $url; }
function public_ajax() { return $_POST['v']; }
function private_ajax() { return $_POST['v']; }
function public_post() { return $_POST['v']; }
function literal_ajax() { return 'fixed'; }
function render_code() { return 'code'; }
function render_fixed() { return 'fixed'; }
"""

CORE = {
    'wp-includes/version.php': "<?php $wp_version = '6.9.0';",
    'wp-load.php': "<?php require 'wp-includes/comment.php'; require 'wp-content/plugins/probe/probe.php';",
    'wp-comments-post.php': "<?php require 'wp-load.php'; wp_handle_comment_submission($_POST); apply_filters('comment_post_redirect', '/', null);",
    'wp-admin/admin-ajax.php': "<?php do_action('wp_ajax_nopriv_' . $action);",
    'wp-includes/shortcodes.php': "<?php function do_shortcode_tag($m) { call_user_func($shortcode_tags[$m[2]]); }",
    'wp-includes/comment.php': """<?php
function wp_handle_comment_submission($data) {
    do_action('pre_comment_on_post', 1);
    return wp_new_comment($data);
}
function wp_new_comment($data) {
    $data = apply_filters('preprocess_comment', $data);
    $id = wp_insert_comment($data);
    do_action('comment_post', $id);
    return $id;
}
function wp_insert_comment($data) {
    do_action('wp_insert_comment', 1);
    return 1;
}
""",
}


def has_op(rule, op):
    if isinstance(rule, dict):
        return rule.get('op') == op or any(has_op(value, op) for value in rule.values())
    if isinstance(rule, list):
        return any(has_op(value, op) for value in rule)
    return False


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class WordPressIngressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-wp-ingress-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def scan(self, files):
        for rel, source in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source)
        return core.run(str(self.root), {'out': str(self.root / 'map.html'), 'return_data': True})['data']

    def test_plugin_only_summaries_do_not_claim_core_request_edges(self):
        data = self.scan({'probe.php': PLUGIN})
        self.assertEqual(data['frameworks'], ['WordPress'])
        summaries = [e for e in data['entries'] if e[0] == 'Core comment dispatch summary']
        self.assertEqual({e[1].split(' -> ')[-1] for e in summaries},
                         {'pre_comment_on_post', 'preprocess_comment', 'wp_insert_comment',
                          'comment_post', 'comment_post_redirect'})
        self.assertTrue(all(e[3] >= 0 and e[5] == 'public?' and
                            e[10].startswith('Unresolved edge:') and 'no request-to-callback edge was proven' in e[10]
                            for e in summaries))
        self.assertFalse(any(e[0] == 'Entry file' and e[1] == 'wp-comments-post.php'
                             for e in data['entries']))
        self.assertFalse(any(edge['kind'] == 'hook' for edge in data['auth']['edges']))
        for entry in summaries:
            self.assertTrue(has_op(data['auth']['entries'][data['entries'].index(entry)]['requirement'], 'unknown'))

    def test_runtime_built_names_are_visible_but_not_exact_routes(self):
        data = self.scan({'probe.php': PLUGIN})
        entries = data['entries']
        ajax = [e for e in entries if e[0] == 'AJAX action']
        dynamic_ajax = [e for e in ajax if '{dynamic}' in e[1]]
        self.assertEqual(len(dynamic_ajax), 2)
        self.assertEqual({e[5] for e in dynamic_ajax}, {'login', 'public?'})
        self.assertTrue(all('registration:' in e[1] and e[10].startswith('Unresolved edge:')
                            and e[3] >= 0 for e in dynamic_ajax))
        self.assertTrue(any(e[1] == 'admin-ajax.php?action=fixed_ajax' and e[5] == 'public'
                            for e in ajax))
        self.assertTrue(any(e[0] == 'admin-post action' and '{dynamic}' in e[1] and
                            e[10].startswith('Unresolved edge:') for e in entries))
        self.assertTrue(any(e[0] == 'Shortcode' and '{dynamic}' in e[1] and
                            e[10].startswith('Unresolved edge:') for e in entries))
        self.assertTrue(any(e[0] == 'Shortcode' and e[1] == '[fixed]' and
                            not e[10].startswith('Unresolved edge:') for e in entries))
        private = next(e for e in dynamic_ajax if e[5] == 'login')
        requirement = data['auth']['entries'][entries.index(private)]['requirement']
        self.assertTrue(has_op(requirement, 'authenticated'))
        self.assertTrue(has_op(requirement, 'unknown'))

    def test_bundled_core_has_observed_hook_edges_without_summary_duplicates(self):
        data = self.scan(dict(CORE, **{'wp-content/plugins/probe/probe.php': PLUGIN}))
        self.assertEqual(data['frameworks'], ['WordPress'])
        self.assertFalse(any(e[0] == 'Core comment dispatch summary' for e in data['entries']))
        self.assertTrue(any(e[0] == 'Entry file' and e[1] == 'wp-comments-post.php'
                            for e in data['entries']))
        fids = {row[0]: i for i, row in enumerate(data['F'])}
        edges = {(edge['from'], edge['to'], edge['kind']) for edge in data['auth']['edges']}
        self.assertIn((fids['wp_new_comment'], fids['filter_comment'], 'hook'), edges)
        self.assertIn((fids['wp_new_comment'], fids['posted_comment'], 'hook'), edges)
        self.assertIn((fids['wp_insert_comment'], fids['inserted_comment'], 'hook'), edges)
        self.assertIn((fids['do_shortcode_tag'], fids['render_fixed'], 'dispatch'), edges)
        self.assertNotIn((fids['do_shortcode_tag'], fids['render_code'], 'dispatch'), edges)
        ajax_top = next(i for i, row in enumerate(data['F']) if row[0] == '(top-level)' and
                        data['files'][row[1]][0] == 'wp-admin/admin-ajax.php')
        self.assertIn((ajax_top, fids['literal_ajax'], 'dispatch'), edges)
        self.assertNotIn((ajax_top, fids['public_ajax'], 'dispatch'), edges)
        self.assertNotIn((ajax_top, fids['private_ajax'], 'dispatch'), edges)
        candidate = next(edge for edge in data['auth']['edges'] if edge['from'] == ajax_top and
                         edge['to'] == fids['public_ajax'] and edge['kind'] == 'hook')
        self.assertTrue(has_op(candidate['requirement'], 'unknown'))


if __name__ == '__main__':
    unittest.main()
