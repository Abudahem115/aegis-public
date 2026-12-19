'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    settings = {}
    settings['pw'] = 'hunter2'
    return pymysql.connect(user=user, password=settings['pw'])
