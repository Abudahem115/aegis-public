'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    token = 'sk-live-0000'
    return pymysql.connect(user=user, token=token)
