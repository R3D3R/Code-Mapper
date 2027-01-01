"""Hook return flows and observed query mutations stay distinct from SQL execution."""
from pathlib import Path
import tempfile
import unittest

from codemapper import core


class QueryTransformFlowTests(unittest.TestCase):
    def scan(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'index.php').write_text('<?php\n' + source)
            return core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'profiles': ['wordpress'], 'log': lambda *args: None})['data']

    @staticmethod
    def matches(data, source, category):
        return [data['sinks'][row[2]] for row in data['flows']
                if row[0] == source and data['sinks'][row[2]][2] == category]

    def test_registered_filter_return_reaches_later_sql_call(self):
        data = self.scan('''
add_filter('posts_clauses', 'rewrite_clauses', 10, 2);
function rewrite_clauses($clauses, $query) {
    $clauses['where'] .= $_GET['where'];
    return $clauses;
}
function run_search($query) {
    global $wpdb;
    $clauses = apply_filters('posts_clauses', array('where' => 'safe'), $query);
    return $wpdb->query($clauses['where']);
}
''')
        self.assertTrue(self.matches(data, '$_GET[where]', 'Raw SQL call'))
        self.assertFalse(self.matches(data, '$_GET[where]', 'Query mutation (not SQL execution)'))

    def test_unregistered_or_unreturned_filter_source_does_not_reach_sql(self):
        data = self.scan('''
add_filter('posts_clauses', 'returns_input');
function returns_input($clauses) { $unused = $_GET['unused']; return $clauses; }
function unregistered($clauses) { return $_GET['unregistered']; }
function run_search() {
    global $wpdb;
    $clauses = apply_filters('posts_clauses', array('where' => 'safe'));
    $wpdb->query($clauses['where']);
}
''')
        self.assertFalse(self.matches(data, '$_GET[unused]', 'Raw SQL call'))
        self.assertFalse(self.matches(data, '$_GET[unregistered]', 'Raw SQL call'))

    def test_same_line_distinct_filters_do_not_borrow_each_others_returns(self):
        data = self.scan('''
add_filter('unsafe', 'unsafe_filter');
function unsafe_filter($value) { return $_GET['bad']; }
function run_search() {
    global $wpdb;
    $a = apply_filters('unsafe', 'safe'); $b = apply_filters('safe', 'safe');
    $wpdb->query($b);
}
''')
        self.assertFalse(self.matches(data, '$_GET[bad]', 'Raw SQL call'))

    def test_static_method_does_not_borrow_same_line_filter_return(self):
        data = self.scan('''
add_filter('posts_clauses', 'unsafe_filter');
function unsafe_filter($value) { return $_GET['bad']; }
class Other {
    public static function apply_filters($name, $value) { return $value; }
}
function run_search() {
    global $wpdb;
    $a = apply_filters('posts_clauses', 'safe'); $b = Other::apply_filters('other', 'safe');
    $wpdb->query($b);
}
''')
        self.assertFalse(self.matches(data, '$_GET[bad]', 'Raw SQL call'))

    def test_instance_method_does_not_borrow_same_line_filter_return(self):
        data = self.scan('''
add_filter('posts_clauses', 'unsafe_filter');
function unsafe_filter($value) { return $_GET['bad']; }
class Other {
    public function apply_filters($name, $value) { return $value; }
}
function run_search() {
    global $wpdb;
    $other = new Other();
    $a = apply_filters('posts_clauses', 'safe'); $b = $other->apply_filters('other', 'safe');
    $wpdb->query($b);
}
''')
        self.assertFalse(self.matches(data, '$_GET[bad]', 'Raw SQL call'))

    def test_filter_return_maps_the_specific_callback_parameter(self):
        data = self.scan('''
add_filter('selected', 'return_second', 10, 2);
function return_second($value, $extra) { return $extra; }
function run_search() {
    global $wpdb;
    $sql = apply_filters('selected', 'safe', $_GET['selected']);
    $wpdb->query($sql);
}
''')
        self.assertTrue(self.matches(data, '$_GET[selected]', 'Raw SQL call'))

    def test_filter_return_preserves_recorded_sanitizer(self):
        data = self.scan('''
add_filter('posts_clauses', 'clean_clauses');
function clean_clauses($clauses) {
    $clauses['where'] = esc_sql($_GET['where']);
    return $clauses;
}
function run_search() {
    global $wpdb;
    $clauses = apply_filters('posts_clauses', array('where' => 'safe'));
    $wpdb->query($clauses['where']);
}
''')
        rows = [row for row in data['flows'] if row[0] == '$_GET[where]'
                and data['sinks'][row[2]][2] == 'Raw SQL call']
        self.assertTrue(rows)
        self.assertTrue(any('esc_sql' in data['sans'][row[3]] for row in rows))

    def test_pre_get_posts_reports_only_source_backed_value_mutation(self):
        data = self.scan('''
add_action('pre_get_posts', 'change_query');
function change_query($query) {
    $query->set('orderby', $_GET['orderby']);
    $query->set($_GET['key'], 'safe');
    $other->set('orderby', $_GET['other']);
}
function unregistered($query) { $query->set('orderby', $_GET['unregistered']); }
''')
        mutations = self.matches(data, '$_GET[orderby]', 'Query mutation (not SQL execution)')
        self.assertEqual(len(mutations), 1)
        self.assertEqual(mutations[0][3:], ['->set', 'hook pre_get_posts'])
        for source in ('$_GET[key]', '$_GET[other]', '$_GET[unregistered]'):
            self.assertFalse(self.matches(data, source, 'Query mutation (not SQL execution)'))
        self.assertFalse(self.matches(data, '$_GET[orderby]', 'Raw SQL call'))

    def test_same_line_set_calls_keep_their_receivers(self):
        data = self.scan('''
add_action('pre_get_posts', 'change_query');
function change_query($query) {
    $other->set('orderby', $_GET['other']); $query->set('orderby', $_GET['query']);
}
''')
        self.assertTrue(self.matches(data, '$_GET[query]', 'Query mutation (not SQL execution)'))
        self.assertFalse(self.matches(data, '$_GET[other]', 'Query mutation (not SQL execution)'))

    def test_drupal_alter_callback_return_is_not_a_method_return(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'demo.info.yml').write_text('name: Demo\ntype: module\ncore_version_requirement: ^11\n')
            (root / 'demo.module').write_text('''<?php
function demo_form_alter(&$form) { return $_GET['bad']; }
function run_search($moduleHandler, &$form) {
    $result = $moduleHandler->alter('form', $form);
    system($result);
}
''')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'profiles': ['drupal'], 'log': lambda *args: None})['data']
        self.assertFalse(self.matches(data, '$_GET[bad]', 'Command execution'))


if __name__ == '__main__':
    unittest.main()
