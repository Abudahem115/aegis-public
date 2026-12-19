'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import sys
from flask import request


def init(app):
    @app.route('/case', methods=['POST'])
    def handle():
        param = request.form.get('name')
        if not param:
            param = ''
        plugin_dir = param
        plugin_dir = '/opt/app/plugins'
        sys.path.append(plugin_dir)
        return 'ok'
